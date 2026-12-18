//! Safe MIME filtering, animated GIF & SVG passthrough, pixel-bomb guard,
//! SIMD Lanczos3 resizing (`fast_image_resize`), and WebP encoding.

use std::io::Cursor;

use bytes::Bytes;
use fast_image_resize::images::Image as FirImage;
use fast_image_resize::{FilterType, IntoImageView, PixelType, ResizeAlg, ResizeOptions, Resizer};
use image::codecs::gif::GifDecoder;
use image::{
    AnimationDecoder, DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits, RgbImage,
    RgbaImage,
};

use crate::error::{ImgCdnError, Result};

/// Origin source reported in the `X-Img-Cdn: ...;src=<source>` response header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginSource {
    /// Loaded from the configured backing media store (`/content/image-source`).
    Store,
    /// Fetched directly from an allowlisted upstream origin host.
    Origin,
    /// Served from the in-memory `moka` cache.
    Cache,
}

impl OriginSource {
    /// Header string representation (`store`, `origin`, or `cache`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::Origin => "origin",
            Self::Cache => "cache",
        }
    }
}

/// Output of the image processing pipeline (cached in `moka`).
#[derive(Debug, Clone)]
pub struct ProcessedImage {
    /// Final image payload bytes.
    pub bytes: Bytes,
    /// Normalized MIME type (`image/webp`, `image/png`, `image/svg+xml`, etc.).
    pub content_type: String,
    /// Format/resize descriptor preceding `;src=...` in `X-Img-Cdn`
    /// (e.g. `webp/w=32`, `webp`, `orig/w=32`, `orig`, or `passthrough`).
    pub format_tag: String,
    /// Origin from which the raw bytes were originally loaded (`store` or `origin`).
    pub source: OriginSource,
}

impl ProcessedImage {
    /// Format the `X-Img-Cdn` response header for this image.
    #[must_use]
    pub fn x_img_cdn_header(&self, from_cache: bool) -> String {
        let src = if from_cache {
            OriginSource::Cache.as_str()
        } else {
            self.source.as_str()
        };
        format!("{};src={src}", self.format_tag)
    }
}

/// Normalize a `Content-Type` header value to its lowercase media type without parameters.
#[must_use]
pub fn normalize_mime(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// Returns `true` only for safe image MIME types allowed through `/img-cdn`.
///
/// Rejects `text/html`, `application/javascript`, `application/octet-stream`, etc.
#[must_use]
pub fn is_safe_image_mime(content_type: &str) -> bool {
    matches!(
        normalize_mime(content_type).as_str(),
        "image/png" | "image/jpeg" | "image/webp" | "image/gif" | "image/svg+xml" | "image/avif"
    )
}

fn image_format_for_mime(mime: &str) -> Option<ImageFormat> {
    match mime {
        "image/png" => Some(ImageFormat::Png),
        "image/jpeg" => Some(ImageFormat::Jpeg),
        "image/webp" => Some(ImageFormat::WebP),
        "image/gif" => Some(ImageFormat::Gif),
        _ => None,
    }
}

fn check_pixel_budget(width: u32, height: u32, max_pixels: u64) -> Result<()> {
    if width == 0 || height == 0 {
        return Err(ImgCdnError::ImageProcessing(
            "image has zero width or height".into(),
        ));
    }
    let pixels = u64::from(width).saturating_mul(u64::from(height));
    if pixels > max_pixels {
        return Err(ImgCdnError::PixelLimitExceeded {
            width,
            height,
            max_pixels,
        });
    }
    Ok(())
}

/// Detect whether a GIF payload contains more than one frame without decoding the full animation.
fn is_animated_gif(bytes: &[u8], max_pixels: u64) -> Result<bool> {
    let mut decoder = GifDecoder::new(Cursor::new(bytes))
        .map_err(|e| ImgCdnError::ImageProcessing(format!("invalid GIF header: {e}")))?;
    let (width, height) = decoder.dimensions();
    check_pixel_budget(width, height, max_pixels)?;

    let mut limits = Limits::default();
    limits.max_image_width = Some(width);
    limits.max_image_height = Some(height);
    limits.max_alloc = Some(
        max_pixels
            .saturating_mul(4)
            .saturating_add(16 * 1024 * 1024),
    );
    let _ = decoder.set_limits(limits);

    let mut frames = decoder.into_frames();
    match frames.next() {
        None => return Ok(false),
        Some(Err(e)) => {
            return Err(ImgCdnError::ImageProcessing(format!(
                "invalid GIF frame: {e}"
            )));
        }
        Some(Ok(_)) => {}
    }
    Ok(matches!(frames.next(), Some(Ok(_))))
}

fn build_reader<'a>(bytes: &'a [u8], mime: &str) -> Result<ImageReader<Cursor<&'a [u8]>>> {
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| ImgCdnError::ImageProcessing(format!("failed to read image header: {e}")))?;
    if reader.format().is_none()
        && let Some(fmt) = image_format_for_mime(mime)
    {
        reader.set_format(fmt);
    }
    Ok(reader)
}

#[cfg(not(feature = "lossy-webp"))]
fn encode_webp(img: &DynamicImage, _source_is_png: bool) -> Result<Vec<u8>> {
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, ImageFormat::WebP)
        .map_err(|e| ImgCdnError::ImageProcessing(format!("WebP encode failed: {e}")))?;
    Ok(out.into_inner())
}

#[cfg(feature = "lossy-webp")]
fn encode_webp(img: &DynamicImage, source_is_png: bool) -> Result<Vec<u8>> {
    let mut cfg = webp::WebPConfig::new()
        .map_err(|()| ImgCdnError::ImageProcessing("failed to initialize WebPConfig".into()))?;
    cfg.method = 4;
    if source_is_png {
        cfg.lossless = 1;
        cfg.near_lossless = 90;
        cfg.quality = 90.0;
    } else {
        cfg.lossless = 0;
        cfg.quality = 92.0;
        cfg.use_sharp_yuv = 1;
    }

    let encoded = match img {
        DynamicImage::ImageRgb8(rgb) => {
            webp::Encoder::from_rgb(rgb.as_raw(), rgb.width(), rgb.height()).encode_advanced(&cfg)
        }
        _ => {
            let rgba = img.to_rgba8();
            webp::Encoder::from_rgba(rgba.as_raw(), rgba.width(), rgba.height())
                .encode_advanced(&cfg)
        }
    }
    .map_err(|e| ImgCdnError::ImageProcessing(format!("libwebp encode failed: {e:?}")))?;

    Ok(encoded.to_vec())
}

fn encode_original_format(img: &DynamicImage, mime: &str) -> Result<Vec<u8>> {
    let mut out = Cursor::new(Vec::new());
    match mime {
        "image/png" => {
            img.write_to(&mut out, ImageFormat::Png)
                .map_err(|e| ImgCdnError::ImageProcessing(format!("PNG encode failed: {e}")))?;
            Ok(out.into_inner())
        }
        "image/jpeg" => {
            let rgb = DynamicImage::ImageRgb8(img.to_rgb8());
            rgb.write_to(&mut out, ImageFormat::Jpeg)
                .map_err(|e| ImgCdnError::ImageProcessing(format!("JPEG encode failed: {e}")))?;
            Ok(out.into_inner())
        }
        "image/webp" => encode_webp(img, false),
        "image/gif" => {
            img.write_to(&mut out, ImageFormat::Gif)
                .map_err(|e| ImgCdnError::ImageProcessing(format!("GIF encode failed: {e}")))?;
            Ok(out.into_inner())
        }
        other => Err(ImgCdnError::UnsupportedMediaType(other.to_string())),
    }
}

/// CPU-bound image processing entry point (run inside `tokio::task::spawn_blocking`).
///
/// Enforces:
/// 1. Safe image MIME allowlist (`415` on HTML/JS/unknown types).
/// 2. Verbatim passthrough for SVG, AVIF, and animated GIFs (multiple frames).
/// 3. Pixel-bomb dimension check (`width * height <= max_pixels`) before full decode.
/// 4. SIMD Lanczos3 downscale via `fast_image_resize` with strict `without_enlargement`.
/// 5. WebP encoding when `accepts_webp` is `true`.
pub fn process_image(
    input: Bytes,
    raw_content_type: &str,
    want_width: u32,
    accepts_webp: bool,
    max_pixels: u64,
    source: OriginSource,
) -> Result<ProcessedImage> {
    let mime = normalize_mime(raw_content_type);
    if !is_safe_image_mime(&mime) {
        return Err(ImgCdnError::UnsupportedMediaType(mime));
    }

    // SVG and AVIF always pass through untouched.
    if mime == "image/svg+xml" || mime == "image/avif" {
        return Ok(ProcessedImage {
            bytes: input,
            content_type: mime,
            format_tag: "passthrough".to_string(),
            source,
        });
    }

    // Animated GIFs (2+ frames) pass through untouched so they are never flattened.
    if mime == "image/gif" && is_animated_gif(&input, max_pixels)? {
        return Ok(ProcessedImage {
            bytes: input,
            content_type: mime,
            format_tag: "passthrough".to_string(),
            source,
        });
    }

    // No resize and no WebP conversion requested — pass through verbatim.
    if want_width == 0 && !accepts_webp {
        return Ok(ProcessedImage {
            bytes: input,
            content_type: mime,
            format_tag: "passthrough".to_string(),
            source,
        });
    }

    // Pixel-bomb guard: inspect header dimensions before decoding full pixel buffers.
    let (orig_width, orig_height) = build_reader(&input, &mime)?
        .into_dimensions()
        .map_err(|e| ImgCdnError::ImageProcessing(format!("failed to read dimensions: {e}")))?;
    check_pixel_budget(orig_width, orig_height, max_pixels)?;

    // Strict without_enlargement: only downscale when requested width is strictly smaller.
    let did_resize = want_width > 0 && want_width < orig_width;
    let (dst_width, dst_height) = if did_resize {
        let w = want_width;
        let h = ((u64::from(orig_height) * u64::from(w) + u64::from(orig_width) / 2)
            / u64::from(orig_width))
        .max(1) as u32;
        (w, h)
    } else {
        (orig_width, orig_height)
    };

    // Fast path when no downscale occurred and output format matches input.
    if !did_resize {
        if !accepts_webp {
            return Ok(ProcessedImage {
                bytes: input,
                content_type: mime,
                format_tag: "orig".to_string(),
                source,
            });
        }
        if mime == "image/webp" {
            return Ok(ProcessedImage {
                bytes: input,
                content_type: mime,
                format_tag: "webp".to_string(),
                source,
            });
        }
    }

    // Decode with explicit memory and dimension limits.
    let mut decode_reader = build_reader(&input, &mime)?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(orig_width);
    limits.max_image_height = Some(orig_height);
    limits.max_alloc = Some(
        max_pixels
            .saturating_mul(8)
            .saturating_add(16 * 1024 * 1024),
    );
    decode_reader.limits(limits);
    let decoded = decode_reader
        .decode()
        .map_err(|e| ImgCdnError::ImageProcessing(format!("image decode failed: {e}")))?;

    // Normalize pixel layout to RGB8 or RGBA8 for SIMD Lanczos3 & WebP compatibility.
    let normalized = if decoded.color().has_alpha() {
        DynamicImage::ImageRgba8(decoded.to_rgba8())
    } else {
        DynamicImage::ImageRgb8(decoded.to_rgb8())
    };

    let final_img = if did_resize {
        let pixel_type = normalized.pixel_type().ok_or_else(|| {
            ImgCdnError::ImageProcessing("unsupported pixel type for resizing".into())
        })?;
        let mut dst_image = FirImage::new(dst_width, dst_height, pixel_type);
        let mut resizer = Resizer::new();
        let options = ResizeOptions::new()
            .resize_alg(ResizeAlg::Convolution(FilterType::Lanczos3))
            .use_alpha(true);
        resizer
            .resize(&normalized, &mut dst_image, &options)
            .map_err(|e| ImgCdnError::ImageProcessing(format!("SIMD resize failed: {e}")))?;

        match pixel_type {
            PixelType::U8x4 => {
                let buf = RgbaImage::from_raw(dst_width, dst_height, dst_image.into_vec())
                    .ok_or_else(|| {
                        ImgCdnError::ImageProcessing("failed to reconstruct RGBA8 buffer".into())
                    })?;
                DynamicImage::ImageRgba8(buf)
            }
            _ => {
                let buf = RgbImage::from_raw(dst_width, dst_height, dst_image.into_vec())
                    .ok_or_else(|| {
                        ImgCdnError::ImageProcessing("failed to reconstruct RGB8 buffer".into())
                    })?;
                DynamicImage::ImageRgb8(buf)
            }
        }
    } else {
        normalized
    };

    if accepts_webp {
        let out = encode_webp(&final_img, mime == "image/png")?;
        let format_tag = if did_resize {
            format!("webp/w={dst_width}")
        } else {
            "webp".to_string()
        };
        Ok(ProcessedImage {
            bytes: Bytes::from(out),
            content_type: "image/webp".to_string(),
            format_tag,
            source,
        })
    } else {
        let out = encode_original_format(&final_img, &mime)?;
        let format_tag = if did_resize {
            format!("orig/w={dst_width}")
        } else {
            "orig".to_string()
        };
        Ok(ProcessedImage {
            bytes: Bytes::from(out),
            content_type: mime,
            format_tag,
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::codecs::gif::GifEncoder;
    use image::{Frame, Rgba};

    fn make_test_png(width: u32, height: u32) -> Bytes {
        let mut img = RgbaImage::new(width, height);
        for y in 0..height {
            for x in 0..width {
                img.put_pixel(x, y, Rgba([(x % 256) as u8, (y % 256) as u8, 128, 255]));
            }
        }
        let mut out = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(img)
            .write_to(&mut out, ImageFormat::Png)
            .expect("encode test PNG");
        Bytes::from(out.into_inner())
    }

    fn make_animated_gif(width: u32, height: u32) -> Bytes {
        let mut out = Vec::new();
        {
            let mut encoder = GifEncoder::new(&mut out);
            let f1 = RgbaImage::from_pixel(width, height, Rgba([255, 0, 0, 255]));
            let f2 = RgbaImage::from_pixel(width, height, Rgba([0, 0, 255, 255]));
            encoder.encode_frame(Frame::new(f1)).expect("frame 1");
            encoder.encode_frame(Frame::new(f2)).expect("frame 2");
        }
        Bytes::from(out)
    }

    #[test]
    fn resizes_png_down_preserving_aspect_ratio() {
        let png = make_test_png(128, 64);
        let processed = process_image(
            png,
            "image/png",
            32,
            false,
            40_000_000,
            OriginSource::Origin,
        )
        .expect("resize should succeed");

        assert_eq!(processed.content_type, "image/png");
        assert_eq!(processed.format_tag, "orig/w=32");
        assert_eq!(processed.x_img_cdn_header(false), "orig/w=32;src=origin");
        assert_eq!(processed.x_img_cdn_header(true), "orig/w=32;src=cache");

        let decoded = image::load_from_memory_with_format(&processed.bytes, ImageFormat::Png)
            .expect("valid PNG output");
        assert_eq!(decoded.width(), 32);
        assert_eq!(decoded.height(), 16);
    }

    #[test]
    fn never_enlarges_when_requested_width_exceeds_original() {
        let png = make_test_png(64, 32);
        let processed = process_image(
            png.clone(),
            "image/png",
            2000,
            false,
            40_000_000,
            OriginSource::Origin,
        )
        .expect("no-enlargement should succeed");

        assert_eq!(processed.content_type, "image/png");
        assert_eq!(processed.format_tag, "orig");
        assert_eq!(processed.bytes, png);

        let decoded = image::load_from_memory_with_format(&processed.bytes, ImageFormat::Png)
            .expect("valid PNG");
        assert_eq!(decoded.width(), 64);
        assert_eq!(decoded.height(), 32);
    }

    #[test]
    fn converts_png_to_webp_when_client_accepts_webp() {
        let png = make_test_png(128, 64);
        let processed = process_image(
            png,
            "image/png; charset=binary",
            32,
            true,
            40_000_000,
            OriginSource::Store,
        )
        .expect("webp conversion should succeed");

        assert_eq!(processed.content_type, "image/webp");
        assert_eq!(processed.format_tag, "webp/w=32");
        assert_eq!(processed.x_img_cdn_header(false), "webp/w=32;src=store");
        assert!(processed.bytes.starts_with(b"RIFF"));
        assert_eq!(&processed.bytes[8..12], b"WEBP");

        let decoded = image::load_from_memory_with_format(&processed.bytes, ImageFormat::WebP)
            .expect("decodable WebP");
        assert_eq!(decoded.width(), 32);
        assert_eq!(decoded.height(), 16);
    }

    #[test]
    fn passes_svg_through_untouched() {
        let svg = Bytes::from_static(
            br#"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><circle cx="8" cy="8" r="6"/></svg>"#,
        );
        let processed = process_image(
            svg.clone(),
            "image/svg+xml; charset=utf-8",
            32,
            true,
            40_000_000,
            OriginSource::Origin,
        )
        .expect("SVG passthrough");

        assert_eq!(processed.content_type, "image/svg+xml");
        assert_eq!(processed.format_tag, "passthrough");
        assert_eq!(processed.x_img_cdn_header(false), "passthrough;src=origin");
        assert_eq!(processed.bytes, svg);
    }

    #[test]
    fn passes_animated_gif_through_without_flattening() {
        let gif = make_animated_gif(32, 32);
        let processed = process_image(
            gif.clone(),
            "image/gif",
            16,
            true,
            40_000_000,
            OriginSource::Origin,
        )
        .expect("animated GIF passthrough");

        assert_eq!(processed.content_type, "image/gif");
        assert_eq!(processed.format_tag, "passthrough");
        assert_eq!(processed.x_img_cdn_header(false), "passthrough;src=origin");
        assert_eq!(processed.bytes, gif);
    }

    #[test]
    fn rejects_pixel_bomb_before_full_decode() {
        let png = make_test_png(32, 32); // 1,024 pixels
        let err = process_image(png, "image/png", 16, true, 500, OriginSource::Origin)
            .expect_err("should trigger pixel-bomb guard");
        assert!(matches!(
            err,
            ImgCdnError::PixelLimitExceeded {
                width: 32,
                height: 32,
                max_pixels: 500
            }
        ));
    }

    #[test]
    fn rejects_non_image_mime_types_with_415() {
        for bad in [
            "text/html; charset=utf-8",
            "application/javascript",
            "text/plain",
            "",
        ] {
            let err = process_image(
                Bytes::from_static(b"<script>alert(1)</script>"),
                bad,
                0,
                true,
                40_000_000,
                OriginSource::Origin,
            )
            .expect_err("must reject unsafe MIME");
            assert!(matches!(err, ImgCdnError::UnsupportedMediaType(_)));
            assert_eq!(err.http_status(), http::StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
    }
}
