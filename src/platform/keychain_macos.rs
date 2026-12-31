//! Client authentication with a macOS Keychain identity. Only the public certificate
//! and a SecKey handle leave Security.framework. The private key stays in Keychain.
use core_foundation::base::{CFType, TCFType};
use core_foundation::number::CFNumber;
use rustls::pki_types::CertificateDer;
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{ClientConfig, RootCertStore, SignatureAlgorithm, SignatureScheme};
use security_framework::certificate::SecCertificate;
use security_framework::identity::SecIdentity;
use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};
use security_framework::key::{Algorithm, SecKey};
use security_framework::policy::SecPolicy;
use security_framework::trust::SecTrust;
use security_framework_sys::base::errSecItemNotFound;
use security_framework_sys::item::kSecAttrKeySizeInBits;
use security_framework_sys::key::{SecKeyIsAlgorithmSupported, kSecKeyOperationTypeSign};
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub struct Certificate {
    pub name: String,
    pub fingerprint: String,
}

fn identities() -> Result<Vec<(SecIdentity, SecCertificate)>, String> {
    let results = ItemSearchOptions::new()
        .class(ItemClass::identity())
        .load_refs(true)
        .limit(Limit::All)
        .search();
    let items = match results {
        Ok(items) => items,
        Err(e) if e.code() == errSecItemNotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Cannot search Keychain ({})", e.code())),
    };
    Ok(items
        .into_iter()
        .filter_map(|item| {
            let SearchResult::Ref(Reference::Identity(identity)) = item else {
                return None;
            };
            let cert = identity.certificate().ok()?;
            Some((identity, cert))
        })
        .collect())
}

fn fingerprint(cert: &SecCertificate) -> String {
    data_encoding::HEXUPPER.encode(&Sha256::digest(cert.to_der()))
}

pub fn certificates() -> Result<Vec<Certificate>, String> {
    let mut choices: Vec<_> = identities()?
        .into_iter()
        .map(|(_, cert)| Certificate {
            name: cert.subject_summary(),
            fingerprint: fingerprint(&cert),
        })
        .collect();
    choices.sort_by(|a, b| a.name.cmp(&b.name).then(a.fingerprint.cmp(&b.fingerprint)));
    choices.dedup_by(|a, b| a.fingerprint == b.fingerprint);
    Ok(choices)
}

pub fn client_config(selected: &str) -> Result<ClientConfig, String> {
    let (identity, cert) = identities()?.into_iter()
        .find(|(_, cert)| fingerprint(cert) == selected)
        .ok_or("Client certificate missing from Keychain. Choose another certificate or remove the selection.")?;
    let key = identity
        .private_key()
        .map_err(|_| "Cannot access the selected Keychain private key")?;
    let certified = CertifiedKey::new(client_chain(&cert), Arc::new(KeychainKey::new(key)?));
    // Match reqwest's rustls-tls feature. The Keychain identity grants no server trust.
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Ok(ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified))))
}

// macOS 11 predates SecTrustCopyCertificateChain. Ask only for locally installed
// intermediates. The server decides whether to trust the client certificate.
#[allow(deprecated)]
fn client_chain(leaf: &SecCertificate) -> Vec<CertificateDer<'static>> {
    let mut chain = vec![leaf.to_der().into()];
    if let Ok(mut trust) =
        SecTrust::create_with_certificates(std::slice::from_ref(leaf), &[SecPolicy::create_x509()])
        && trust.set_network_fetch_allowed(false).is_ok()
    {
        let _ = trust.evaluate_with_error();
        for index in 1..trust.certificate_count() {
            if let Some(cert) = trust.certificate_at_index(index)
                && cert.subject() != cert.issuer()
            {
                chain.push(cert.to_der().into());
            }
        }
    }
    chain
}

#[derive(Debug)]
struct KeychainKey {
    key: SecKey,
    algorithm: SignatureAlgorithm,
    schemes: Vec<SignatureScheme>,
}

// rustls provides the full handshake message. Security.framework hashes it once.
fn signing_algorithm(scheme: SignatureScheme) -> Option<Algorithm> {
    use SignatureScheme::*;
    Some(match scheme {
        ECDSA_NISTP256_SHA256 => Algorithm::ECDSASignatureMessageX962SHA256,
        ECDSA_NISTP384_SHA384 => Algorithm::ECDSASignatureMessageX962SHA384,
        ECDSA_NISTP521_SHA512 => Algorithm::ECDSASignatureMessageX962SHA512,
        RSA_PSS_SHA256 => Algorithm::RSASignatureMessagePSSSHA256,
        RSA_PSS_SHA384 => Algorithm::RSASignatureMessagePSSSHA384,
        RSA_PSS_SHA512 => Algorithm::RSASignatureMessagePSSSHA512,
        RSA_PKCS1_SHA256 => Algorithm::RSASignatureMessagePKCS1v15SHA256,
        RSA_PKCS1_SHA384 => Algorithm::RSASignatureMessagePKCS1v15SHA384,
        RSA_PKCS1_SHA512 => Algorithm::RSASignatureMessagePKCS1v15SHA512,
        _ => return None,
    })
}

impl KeychainKey {
    fn new(key: SecKey) -> Result<Self, String> {
        use SignatureScheme::*;
        let attributes = key.attributes();
        // SAFETY: the dictionary owns the value while we take a retained reference.
        let bits = unsafe {
            attributes
                .find(kSecAttrKeySizeInBits.cast())
                .map(|value| CFType::wrap_under_get_rule(*value))
        }
        .and_then(|value| value.downcast::<CFNumber>())
        .and_then(|n| n.to_i64());
        let (algorithm, candidates): (_, &[SignatureScheme]) = match bits {
            Some(256) => (SignatureAlgorithm::ECDSA, &[ECDSA_NISTP256_SHA256]),
            Some(384) => (SignatureAlgorithm::ECDSA, &[ECDSA_NISTP384_SHA384]),
            Some(521) => (SignatureAlgorithm::ECDSA, &[ECDSA_NISTP521_SHA512]),
            Some(2048..) => (
                SignatureAlgorithm::RSA,
                &[
                    RSA_PSS_SHA256,
                    RSA_PSS_SHA384,
                    RSA_PSS_SHA512,
                    RSA_PKCS1_SHA256,
                    RSA_PKCS1_SHA384,
                    RSA_PKCS1_SHA512,
                ],
            ),
            _ => return Err("Unsupported Keychain key size for TLS".into()),
        };
        let schemes: Vec<_> = candidates
            .iter()
            .copied()
            .filter(|&scheme| {
                signing_algorithm(scheme).is_some_and(|algorithm| {
                    // SAFETY: the SecKey and the system algorithm constant live through this call.
                    unsafe {
                        SecKeyIsAlgorithmSupported(
                            key.as_concrete_TypeRef(),
                            kSecKeyOperationTypeSign,
                            algorithm.into(),
                        ) != 0
                    }
                })
            })
            .collect();
        if schemes.is_empty() {
            return Err("This Keychain identity cannot sign TLS messages".into());
        }
        Ok(Self {
            key,
            algorithm,
            schemes,
        })
    }
}

impl SigningKey for KeychainKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = *self.schemes.iter().find(|s| offered.contains(s))?;
        Some(Box::new(KeychainSigner {
            key: self.key.clone(),
            scheme,
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

#[derive(Debug)]
struct KeychainSigner {
    key: SecKey,
    scheme: SignatureScheme,
}

impl Signer for KeychainSigner {
    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let algorithm = signing_algorithm(self.scheme)
            .ok_or_else(|| rustls::Error::General("Unsupported TLS signature scheme".into()))?;
        self.key
            .create_signature(algorithm, message)
            .map_err(|_| rustls::Error::General("Keychain signing failed".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use security_framework::key::{GenerateKeyOptions, KeyType};

    #[test]
    fn signs_only_compatible_tls_schemes_with_ephemeral_keys() {
        use SignatureScheme::*;
        for (kind, size, scheme, other) in [
            (
                KeyType::ec_sec_prime_random(),
                256,
                ECDSA_NISTP256_SHA256,
                ECDSA_NISTP384_SHA384,
            ),
            (
                KeyType::ec_sec_prime_random(),
                384,
                ECDSA_NISTP384_SHA384,
                ECDSA_NISTP256_SHA256,
            ),
            (KeyType::rsa(), 2048, RSA_PSS_SHA256, ECDSA_NISTP256_SHA256),
        ] {
            // No location means the generated key is never persisted.
            let key = SecKey::new(
                GenerateKeyOptions::default()
                    .set_key_type(kind)
                    .set_size_in_bits(size),
            )
            .unwrap();
            let public = key.public_key().unwrap();
            let key = KeychainKey::new(key).unwrap();
            assert!(key.choose_scheme(&[other]).is_none());
            let signer = key.choose_scheme(&[other, scheme]).unwrap();
            assert_eq!(signer.scheme(), scheme);
            let signature = signer.sign(b"test message").unwrap();
            assert!(
                public
                    .verify_signature(
                        signing_algorithm(scheme).unwrap(),
                        b"test message",
                        &signature
                    )
                    .unwrap()
            );
        }
    }
}
