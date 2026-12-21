//! Conversión de P12 al formato que acepta el Llavero de Apple (20-dic-2026).
//!
//! El Llavero no importa los P12 modernos de OpenSSL 3 (PBES2/AES-256 con MAC SHA-256) ni los que tienen contraseña
//! vacía: responde «MAC verification failed» (-25264) aunque la contraseña sea correcta. Aquí se abre el P12 en memoria
//! y se vuelve a empaquetar con 3DES y MAC SHA-1 (el formato clásico). Nada se escribe en disco.

use crate::Error;
use p12_keystore::{EncryptionAlgorithm, KeyStore, MacAlgorithm, Pkcs12ImportPolicy};

/// Devuelve el mismo certificado y llave en formato compatible, protegido con `clave_nueva`.
pub fn a_formato_compatible(p12: &[u8], clave: &str, clave_nueva: &str) -> Result<Vec<u8>, Error> {
    let ks = KeyStore::from_pkcs12(p12, clave, Pkcs12ImportPolicy::Strict).map_err(|e| Error::Llave(format!("No se pudo abrir el P12: {e}")))?;
    if ks.private_key_chain().is_none() {
        return Err(Error::Llave("El P12 no trae un certificado con su llave privada".into()));
    }
    ks.writer(clave_nueva)
        .encryption_algorithm(EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc)
        .mac_algorithm(MacAlgorithm::HmacSha1)
        .write()
        .map_err(|e| Error::Llave(format!("No se pudo convertir el P12: {e}")))
}
