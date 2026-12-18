'use strict';

const cds = require('@sap/cds');

// Map service projections onto the existing tutorials-hana base tables directly so this
// read-only pilot never requires creating HANA views or mutating the shared HDI schema.
const BASE_ENTITY_MAP = {
  'CatalogService.Tutorials': 'com.sap.developers.ims.Tutorials',
  'CatalogService.Missions': 'com.sap.developers.ims.Missions',
  'CatalogService.Groups': 'com.sap.developers.ims.Groups',
};

module.exports = cds.service.impl(function () {
  if (this.name === 'CatalogService') {
    this.on('READ', ['Tutorials', 'Missions', 'Groups'], async (req) => {
      const baseEntity = BASE_ENTITY_MAP[req.target.name];
      if (!baseEntity || !req.query?.SELECT?.from?.ref) {
        return cds.db.run(req.query);
      }
      // Rewrite SELECT target from the virtual service view to the existing HANA base table
      const rewritten = cds.ql.clone(req.query);
      rewritten.SELECT.from.ref = [baseEntity, ...rewritten.SELECT.from.ref.slice(1)];
      return cds.db.run(rewritten);
    });
  }

  if (this.name === 'SecureService') {
    this.on('whoAmI', (req) => {
      const user = req.user || {};
      const attr = user.attr || {};
      return {
        id: String(user.id || 'unknown'),
        email: String(attr.email || ''),
        givenName: String(attr.givenName || attr.given_name || ''),
        familyName: String(attr.familyName || attr.family_name || ''),
        isAdmin: Boolean(user.is && user.is('Admin')),
        servedBy: 'cap-nodejs-behind-cap-edge-rs',
      };
    });
  }
});
