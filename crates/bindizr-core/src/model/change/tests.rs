use serde_json::json;

use super::*;

/// Verify that the scalar columns and API object preserve the same actor kind and name.
#[test]
fn actor_columns_match_the_api_identity() {
    for actor in [
        ChangeActor::Token {
            name: "admin".to_string(),
        },
        ChangeActor::TsigKey {
            name: "admin".to_string(),
        },
    ] {
        let (kind, name) = actor.as_columns();

        assert_eq!(
            serde_json::to_value(&actor).unwrap(),
            json!({ "kind": kind, "name": name })
        );
        let decoded = Option::<ChangeActor>::try_from(ChangeActorColumns {
            actor_kind: Some(kind.to_string()),
            actor_name: Some(name.to_string()),
        })
        .unwrap();

        assert_eq!(decoded, Some(actor));
    }
}

/// Verify that corrupt column pairs fail decoding instead of dropping or inventing an identity.
#[test]
fn actor_columns_decode_only_complete_known_identities() {
    assert_eq!(
        Option::<ChangeActor>::try_from(ChangeActorColumns {
            actor_kind: None,
            actor_name: None,
        })
        .unwrap(),
        None
    );

    for (kind, name, expected) in [
        (Some("token"), None, DecodeChangeActorError::Incomplete),
        (None, Some("admin"), DecodeChangeActorError::Incomplete),
        (
            Some("unknown"),
            Some("admin"),
            DecodeChangeActorError::UnknownKind {
                value: "unknown".to_string(),
            },
        ),
    ] {
        assert_eq!(
            Option::<ChangeActor>::try_from(ChangeActorColumns {
                actor_kind: kind.map(str::to_string),
                actor_name: name.map(str::to_string),
            }),
            Err(expected),
            "kind={kind:?}, name={name:?}"
        );
    }
}

/// Verify that `ChangeSource` has one spelling across `as_str`, serde, and `FromStr`.
#[test]
fn change_source_spells_itself_once() {
    for value in [
        ChangeSource::Api,
        ChangeSource::Socket,
        ChangeSource::Nsupdate,
        ChangeSource::System,
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(value.as_str()));
        assert_eq!(
            serde_json::from_value::<ChangeSource>(json!(value.as_str())).unwrap(),
            value
        );
        assert_eq!(value.as_str().parse::<ChangeSource>().unwrap(), value);
    }
}
