// SPDX-License-Identifier: AGPL-3.0-only

use registry::{
    pickle::{Pickle, PickledStream},
    schema::{enums::Permission, prelude::ObjectType, structs::Branding},
    types::{EnumImpl, ObjectImpl},
};

#[test]
fn full_branding_round_trips_without_activation_fields() {
    let branding = Branding {
        display_name: Some("Glacier Mail".into()),
        logo: Some("https://example.org/logo.png".into()),
        hide_powered_by: Some(true),
        ..Default::default()
    };
    let json = serde_json::to_value(&branding).unwrap();
    assert!(json.get("apiKey").is_none());
    assert!(json.get("licenseKey").is_none());
    assert_eq!(json["displayName"], "Glacier Mail");
    assert_eq!(json["logo"], "https://example.org/logo.png");

    let bytes = branding.to_pickled_vec();
    assert_eq!(
        Branding::unpickle(&mut PickledStream::new(&bytes).unwrap()).unwrap(),
        branding
    );
}

#[test]
fn enterprise_object_and_permissions_are_retired_while_branding_is_active() {
    assert!(ObjectType::parse("Enterprise").is_none());
    assert!(ObjectType::from_id(40).is_none());
    assert_eq!(ObjectType::parse("Branding"), Some(ObjectType::Branding));
    assert_eq!(ObjectType::Branding.as_str(), "Branding");

    assert!(Permission::parse("sysEnterpriseGet").is_none());
    assert!(Permission::parse("sysEnterpriseUpdate").is_none());
    assert!(Permission::from_id(363).unwrap().is_retired());
    assert!(Permission::from_id(364).unwrap().is_retired());
    assert_eq!(
        Permission::parse("sysBrandingGet"),
        Some(Permission::SysBrandingGet)
    );
    assert_eq!(
        Permission::parse("sysBrandingUpdate"),
        Some(Permission::SysBrandingUpdate)
    );
    assert!(!Permission::SysBrandingGet.is_retired());
    assert!(!Permission::SysBrandingUpdate.is_retired());
}
