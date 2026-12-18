using { com.sap.developers.ims as db } from '../db/schema';

/// Public read-only OData v4 catalog served by CAP Node.js behind `cap-edge-rs`.
@path: '/odata/v4/catalog'
@requires: 'any'
service CatalogService {
  @readonly
  entity Tutorials as projection on db.Tutorials;

  @readonly
  entity Missions as projection on db.Missions;

  @readonly
  entity Groups as projection on db.Groups;
}

/// XSUAA-protected OData v4 service proving end-to-end SSO + JWT forwarding
/// across `approuter-rs` -> `@sap/approuter` -> `cap-edge-rs` -> `cds-serve`.
@path: '/odata/v4/secure'
@requires: 'authenticated-user'
service SecureService {
  type CallerInfo {
    id          : String;
    email       : String;
    givenName   : String;
    familyName  : String;
    isAdmin     : Boolean;
    servedBy    : String;
  }

  function whoAmI() returns CallerInfo;
}
