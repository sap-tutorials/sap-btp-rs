'use strict';

const cds = require('@sap/cds');

cds.on('bootstrap', (app) => {
  // Readiness endpoint polled by `cap-edge-rs` supervisor before binding CF $PORT.
  app.get('/health/ready', (_req, res) => {
    res.status(200).json({
      status: 'ready',
      runtime: 'cap-nodejs',
      cdsVersion: cds.version,
    });
  });

  // Fallback handler when a tutorial BLOB misses in Rust edge (e.g. group-*/mission-* or unknown slug).
  app.get('/content/tutorials/:slug', (req, res) => {
    res.status(404).json({
      error: 'tutorial_not_found_in_edge_fallback',
      slug: req.params.slug,
      note: 'Passthrough reached CAP Node.js cds-serve cleanly.',
    });
  });
});

module.exports = cds.server;
