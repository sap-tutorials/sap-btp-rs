// Read-only facades onto the existing tutorials-hana HDI container tables.
// `@cds.persistence.exists` guarantees CAP never attempts DDL / schema mutations.
namespace com.sap.developers.ims;

@cds.persistence.exists
entity Tutorials {
  key ID                    : UUID;
      slug                  : String(255);
      title                 : String(255);
      description           : LargeString;
      status                : String(50);
      primaryTag            : String(255);
      experienceTag         : String(255);
      averageTimeToComplete : Integer;
      stepCount             : Integer;
      visibility            : String(50);
      modifiedAt            : Timestamp;
}

@cds.persistence.exists
entity Missions {
  key ID                    : UUID;
      slug                  : String(255);
      title                 : String(255);
      description           : LargeString;
      status                : String(50);
      primaryTag            : String(255);
      experienceTag         : String(255);
      missionType           : String(20);
      published             : Boolean;
      modifiedAt            : Timestamp;
}

@cds.persistence.exists
entity Groups {
  key ID                    : UUID;
      slug                  : String(255);
      title                 : String(255);
      description           : LargeString;
      status                : String(50);
      primaryTag            : String(255);
      experienceTag         : String(255);
      published             : Boolean;
      modifiedAt            : Timestamp;
}
