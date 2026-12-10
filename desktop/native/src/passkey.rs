//! Passkeys (WebAuthn) through Windows itself: Windows Hello, a security key
//! or a phone. The server sends the same options a browser would get, and the
//! answer has the same form as the website's (`passkeys.ts`).

use serde_json::{json, Value};

use crate::crypto::{from_b64, to_b64url};

/// What the browser calls clientDataJSON: it ties the answer to this server.
fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
    json!({
        "type": kind,
        "challenge": challenge,
        "origin": origin.trim_end_matches('/'),
        "crossOrigin": false,
    })
    .to_string()
    .into_bytes()
}

#[cfg_attr(not(windows), allow(dead_code))]
fn from_b64url(value: &str) -> Option<Vec<u8>> {
    let mut standard = value.replace('-', "+").replace('_', "/");
    while !standard.len().is_multiple_of(4) {
        standard.push('=');
    }
    from_b64(&standard).ok()
}

/// The options may be wrapped in "publicKey" (as browsers take them).
fn inner(options: &Value) -> &Value {
    options.get("publicKey").unwrap_or(options)
}

/// The ids of a credential list ("excludeCredentials", "allowCredentials").
#[cfg_attr(not(windows), allow(dead_code))]
fn credential_ids(list: &Value) -> Vec<Vec<u8>> {
    list.as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item["id"].as_str().and_then(from_b64url))
                .collect()
        })
        .unwrap_or_default()
}

/// 1 = required, 2 = preferred, 3 = discouraged (the numbers Windows uses).
#[cfg_attr(not(windows), allow(dead_code))]
fn verification(value: &Value) -> u32 {
    match value.as_str() {
        Some("required") => 1,
        Some("discouraged") => 3,
        _ => 2,
    }
}

fn created_answer(id: &[u8], client: &[u8], attestation: &[u8]) -> Value {
    json!({
        "id": to_b64url(id),
        "rawId": to_b64url(id),
        "type": "public-key",
        "response": {
            "clientDataJSON": to_b64url(client),
            "attestationObject": to_b64url(attestation),
            "transports": [],
        },
        "clientExtensionResults": {},
    })
}

fn signed_answer(id: &[u8], client: &[u8], data: &[u8], signature: &[u8], user: &[u8]) -> Value {
    json!({
        "id": to_b64url(id),
        "rawId": to_b64url(id),
        "type": "public-key",
        "response": {
            "clientDataJSON": to_b64url(client),
            "authenticatorData": to_b64url(data),
            "signature": to_b64url(signature),
            "userHandle": if user.is_empty() { Value::Null } else { json!(to_b64url(user)) },
        },
        "clientExtensionResults": {},
    })
}

/// Creates a new passkey from the server's registration options. Blocks
/// until the person finished or cancelled the Windows dialog.
pub fn create(options: &Value, origin: &str) -> Result<Value, String> {
    let options = inner(options);
    let challenge = options["challenge"].as_str().unwrap_or_default();
    let client = client_data("webauthn.create", challenge, origin);
    let (id, attestation) = platform::create(options, &client)?;
    Ok(created_answer(&id, &client, &attestation))
}

/// Signs the server's login challenge with one of the account's passkeys.
pub fn get(options: &Value, origin: &str) -> Result<Value, String> {
    let options = inner(options);
    let challenge = options["challenge"].as_str().unwrap_or_default();
    let client = client_data("webauthn.get", challenge, origin);
    let signed = platform::get(options, &client)?;
    Ok(signed_answer(
        &signed.id,
        &client,
        &signed.data,
        &signed.signature,
        &signed.user,
    ))
}

/// Whether this computer can use passkeys at all.
pub fn supported() -> bool {
    platform::supported()
}

struct Signed {
    id: Vec<u8>,
    data: Vec<u8>,
    signature: Vec<u8>,
    user: Vec<u8>,
}

#[cfg(windows)]
mod platform {
    use super::*;
    use crate::i18n::t;
    use windows::{
        core::{HSTRING, PCWSTR},
        Win32::{Networking::WindowsWebServices::*, UI::WindowsAndMessaging::GetForegroundWindow},
    };

    pub fn supported() -> bool {
        // SAFETY: takes no arguments; 0 when webauthn.dll has no such call.
        unsafe { WebAuthNGetApiVersionNumber() >= 1 }
    }

    fn failed(error: windows::core::Error) -> String {
        crate::log::warn(&format!("passkey: {error}"));
        t("twofa.passkeyCancelled")
    }

    /// Copies `len` bytes Windows handed out.
    unsafe fn bytes(pointer: *const u8, len: u32) -> Vec<u8> {
        if pointer.is_null() || len == 0 {
            return Vec::new();
        }
        // SAFETY: the caller passes a buffer of that length owned by Windows.
        unsafe { std::slice::from_raw_parts(pointer, len as usize).to_vec() }
    }

    fn client_info(client: &[u8]) -> WEBAUTHN_CLIENT_DATA {
        WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: client.len() as u32,
            pbClientDataJSON: client.as_ptr().cast_mut(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        }
    }

    fn credentials(ids: &mut [Vec<u8>]) -> Vec<WEBAUTHN_CREDENTIAL> {
        ids.iter_mut()
            .map(|id| WEBAUTHN_CREDENTIAL {
                dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
                cbId: id.len() as u32,
                pbId: id.as_mut_ptr(),
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            })
            .collect()
    }

    pub fn create(options: &Value, client: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        let text = |value: &Value| HSTRING::from(value.as_str().unwrap_or_default());
        let rp_id = text(&options["rp"]["id"]);
        let rp_name = text(&options["rp"]["name"]);
        let user_name = text(&options["user"]["name"]);
        let user_display = text(&options["user"]["displayName"]);
        let mut user_id = options["user"]["id"]
            .as_str()
            .and_then(from_b64url)
            .unwrap_or_default();
        let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
            pwszId: PCWSTR(rp_id.as_ptr()),
            pwszName: PCWSTR(rp_name.as_ptr()),
            pwszIcon: PCWSTR::null(),
        };
        let user = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
            cbId: user_id.len() as u32,
            pbId: user_id.as_mut_ptr(),
            pwszName: PCWSTR(user_name.as_ptr()),
            pwszIcon: PCWSTR::null(),
            pwszDisplayName: PCWSTR(user_display.as_ptr()),
        };
        let mut algorithms: Vec<WEBAUTHN_COSE_CREDENTIAL_PARAMETER> = options["pubKeyCredParams"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|item| item["alg"].as_i64())
                    .map(|alg| WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
                        dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
                        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                        lAlg: alg as i32,
                    })
                    .collect()
            })
            .unwrap_or_default();
        if algorithms.is_empty() {
            // ES256, what every authenticator can do.
            algorithms.push(WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
                dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                lAlg: -7,
            });
        }
        let parameters = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
            cCredentialParameters: algorithms.len() as u32,
            pCredentialParameters: algorithms.as_mut_ptr(),
        };
        let mut excluded = credential_ids(&options["excludeCredentials"]);
        let mut excluded_list = credentials(&mut excluded);
        let selection = &options["authenticatorSelection"];
        let make = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3,
            dwTimeoutMilliseconds: options["timeout"].as_u64().unwrap_or(60_000) as u32,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: excluded_list.len() as u32,
                pCredentials: excluded_list.as_mut_ptr(),
            },
            dwAuthenticatorAttachment: match selection["authenticatorAttachment"].as_str() {
                Some("platform") => WEBAUTHN_AUTHENTICATOR_ATTACHMENT_PLATFORM,
                Some("cross-platform") => WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
                _ => WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
            },
            bRequireResidentKey: (selection["residentKey"].as_str() == Some("required")
                || selection["requireResidentKey"].as_bool() == Some(true))
            .into(),
            dwUserVerificationRequirement: verification(&selection["userVerification"]),
            dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            ..Default::default()
        };
        let info = client_info(client);
        // SAFETY: every pointer in the structures points at a value that
        // lives until the call returns; the result is copied and then freed
        // with the matching call.
        unsafe {
            let result = WebAuthNAuthenticatorMakeCredential(
                GetForegroundWindow(),
                &rp,
                &user,
                &parameters,
                &info,
                Some(&make),
            )
            .map_err(failed)?;
            if result.is_null() {
                return Err(t("twofa.passkeyCancelled"));
            }
            let id = bytes((*result).pbCredentialId, (*result).cbCredentialId);
            let attestation = bytes((*result).pbAttestationObject, (*result).cbAttestationObject);
            WebAuthNFreeCredentialAttestation(Some(result));
            Ok((id, attestation))
        }
    }

    pub fn get(options: &Value, client: &[u8]) -> Result<Signed, String> {
        let rp_id = HSTRING::from(options["rpId"].as_str().unwrap_or_default());
        let mut allowed = credential_ids(&options["allowCredentials"]);
        let mut allowed_list = credentials(&mut allowed);
        let assertion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_3,
            dwTimeoutMilliseconds: options["timeout"].as_u64().unwrap_or(60_000) as u32,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: allowed_list.len() as u32,
                pCredentials: allowed_list.as_mut_ptr(),
            },
            dwUserVerificationRequirement: verification(&options["userVerification"]),
            ..Default::default()
        };
        let info = client_info(client);
        // SAFETY: as in `create`.
        unsafe {
            let result = WebAuthNAuthenticatorGetAssertion(
                GetForegroundWindow(),
                PCWSTR(rp_id.as_ptr()),
                &info,
                Some(&assertion),
            )
            .map_err(failed)?;
            if result.is_null() {
                return Err(t("twofa.passkeyCancelled"));
            }
            let signed = Signed {
                id: bytes((*result).Credential.pbId, (*result).Credential.cbId),
                data: bytes((*result).pbAuthenticatorData, (*result).cbAuthenticatorData),
                signature: bytes((*result).pbSignature, (*result).cbSignature),
                user: bytes((*result).pbUserId, (*result).cbUserId),
            };
            WebAuthNFreeAssertion(result);
            Ok(signed)
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub fn supported() -> bool {
        false
    }

    pub fn create(_options: &Value, _client: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
        Err(crate::i18n::t("native.passkeyUnsupported"))
    }

    pub fn get(_options: &Value, _client: &[u8]) -> Result<Signed, String> {
        Err(crate::i18n::t("native.passkeyUnsupported"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_data_names_the_server_like_a_browser() {
        let data: Value = serde_json::from_slice(&client_data(
            "webauthn.get",
            "abc-_",
            "https://example.org/",
        ))
        .unwrap();
        assert_eq!(data["type"], "webauthn.get");
        assert_eq!(data["challenge"], "abc-_");
        assert_eq!(data["origin"], "https://example.org");
        assert_eq!(data["crossOrigin"], false);
    }

    #[test]
    fn options_are_read_like_the_website_does() {
        let options = json!({ "publicKey": {
            "challenge": "AQID",
            "excludeCredentials": [{ "type": "public-key", "id": "-_8" }, { "id": 5 }],
            "authenticatorSelection": { "userVerification": "required" },
        }});
        let options = inner(&options);
        assert_eq!(
            credential_ids(&options["excludeCredentials"]),
            vec![vec![0xfb, 0xff]]
        );
        assert_eq!(
            verification(&options["authenticatorSelection"]["userVerification"]),
            1
        );
        assert_eq!(verification(&Value::Null), 2);
    }

    #[test]
    fn answers_have_the_form_the_server_expects() {
        let made = created_answer(&[0xfb, 0xff], b"{}", &[1, 2, 3]);
        assert_eq!(made["id"], "-_8");
        assert_eq!(made["rawId"], "-_8");
        assert_eq!(made["type"], "public-key");
        assert_eq!(made["response"]["attestationObject"], "AQID");
        let signed = signed_answer(&[1], b"{}", &[2], &[3], &[]);
        assert_eq!(signed["response"]["userHandle"], Value::Null);
        assert_eq!(signed["response"]["signature"], "Aw");
    }
}
