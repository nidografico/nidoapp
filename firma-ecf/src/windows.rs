//! Llave en el almacén de Windows (CNG), marcada como NO exportable (F2-03).
//!
//! - Importar: el P12 entra al almacén «Personal» del usuario de Windows (CurrentUser\My). Sin la marca
//!   CRYPT_EXPORTABLE, Windows no deja sacar la llave privada; solo ese usuario de Windows puede firmar.
//! - Firmar: SHA-256 aquí y `NCryptSignHash` con relleno PKCS#1 v1.5 (igual que openssl_sign del PHP).
//! - Windows no muestra avisos al firmar (decisión 2026-12-20): el control de acceso lo hará el PIN de la app.

use crate::{Error, Firmante};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use sha2::{Digest, Sha256};
use std::ffi::c_void;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::BOOL;
use windows::Win32::Security::Cryptography::*;

/// Llave cuyo material vive en Windows; aquí solo hay un identificador.
pub struct LlaveWindows {
    cert: *const CERT_CONTEXT,
    llave: NCRYPT_KEY_HANDLE,
    liberar_llave: bool,
    almacen: HCERTSTORE,
}

// Los identificadores de CNG se pueden usar desde otro hilo; la app firma de a un documento.
unsafe impl Send for LlaveWindows {}

fn texto_ancho(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn err_win(paso: &str, e: windows::core::Error) -> Error {
    Error::Llave(format!("{paso}: {} (0x{:08X})", e.message(), e.code().0 as u32))
}

impl LlaveWindows {
    /// Importa un P12. `guardar = true` lo deja en el almacén Personal del usuario (uso real);
    /// `false` lo usa solo mientras viva este objeto (pruebas: no deja nada en la PC).
    ///
    /// Si Windows no entiende cómo viene empaquetado el P12 (p. ej. 0x80092002, «error de codificación»: P12 de
    /// algunas autoridades certificadoras), se abre en memoria y se vuelve a empaquetar en el formato clásico
    /// (3DES + MAC SHA-1) con una contraseña temporal, y se intenta una sola vez más. Nada se escribe en disco.
    pub fn importar_p12(p12: &[u8], clave: &str, guardar: bool) -> Result<Self, Error> {
        match Self::importar_directo(p12, clave, guardar) {
            Ok(l) => Ok(l),
            Err(original) => {
                let temporal = "asistorapp-importar";
                let texto = |e: &Error| match e {
                    Error::Llave(m) | Error::Firma(m) | Error::XmlInvalido(m) => m.clone(),
                };
                let compatible = crate::p12::a_formato_compatible(p12, clave, temporal)
                    // Si tampoco se puede abrir aquí, casi siempre es la contraseña: se muestran los dos motivos.
                    .map_err(|e| Error::Llave(format!("{} · {}", texto(&original), texto(&e))))?;
                Self::importar_directo(&compatible, temporal, guardar)
            }
        }
    }

    fn importar_directo(p12: &[u8], clave: &str, guardar: bool) -> Result<Self, Error> {
        let blob = CRYPT_INTEGER_BLOB { cbData: p12.len() as u32, pbData: p12.as_ptr() as *mut u8 };
        let clave_w = texto_ancho(clave);
        // Sin CRYPT_EXPORTABLE: la llave queda no exportable.
        let mut flags = CRYPT_USER_KEYSET | PKCS12_ALWAYS_CNG_KSP;
        if !guardar {
            flags |= PKCS12_NO_PERSIST_KEY;
        }
        unsafe {
            let temporal = PFXImportCertStore(&blob, PCWSTR(clave_w.as_ptr()), flags).map_err(|e| err_win("No se pudo importar el P12 (revisa la contraseña)", e))?;
            let resultado = (|| {
                let cert = Self::cert_con_llave(temporal).ok_or_else(|| Error::Llave("El P12 no trae un certificado con su llave privada".into()))?;
                if guardar {
                    let personal = CertOpenStore(
                        CERT_STORE_PROV_SYSTEM_W,
                        CERT_QUERY_ENCODING_TYPE(0),
                        HCRYPTPROV_LEGACY(0),
                        CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_CURRENT_USER),
                        Some(w!("MY").as_ptr() as *const c_void),
                    )
                    .map_err(|e| err_win("No se pudo abrir el almacén Personal", e))?;
                    let mut copia: *mut CERT_CONTEXT = std::ptr::null_mut();
                    let r = CertAddCertificateContextToStore(personal, cert, CERT_STORE_ADD_REPLACE_EXISTING, Some(&mut copia));
                    let _ = CertFreeCertificateContext(Some(cert));
                    r.map_err(|e| err_win("No se pudo guardar el certificado en Windows", e))?;
                    Self::desde_cert(copia, personal)
                } else {
                    Self::desde_cert(cert, temporal)
                }
            })();
            if guardar || resultado.is_err() {
                let _ = CertCloseStore(temporal, 0);
            }
            resultado
        }
    }

    /// Abre un certificado ya importado en el almacén Personal por su huella SHA-1 (hex).
    pub fn abrir_por_huella(huella_hex: &str) -> Result<Self, Error> {
        let bytes: Vec<u8> = (0..huella_hex.len())
            .step_by(2)
            .filter_map(|i| huella_hex.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok()))
            .collect();
        if bytes.len() != 20 {
            return Err(Error::Llave("La huella debe tener 40 caracteres hexadecimales".into()));
        }
        unsafe {
            let personal = CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                CERT_QUERY_ENCODING_TYPE(0),
                HCRYPTPROV_LEGACY(0),
                CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG.0),
                Some(w!("MY").as_ptr() as *const c_void),
            )
            .map_err(|e| err_win("No se pudo abrir el almacén Personal", e))?;
            let hash = CRYPT_INTEGER_BLOB { cbData: 20, pbData: bytes.as_ptr() as *mut u8 };
            let cert = CertFindCertificateInStore(personal, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_HASH, Some(&hash as *const _ as *const c_void), None);
            if cert.is_null() {
                let _ = CertCloseStore(personal, 0);
                return Err(Error::Llave("No está ese certificado en el almacén Personal de Windows".into()));
            }
            Self::desde_cert(cert, personal)
        }
    }

    unsafe fn cert_con_llave(almacen: HCERTSTORE) -> Option<*const CERT_CONTEXT> {
        let mut prev: Option<*const CERT_CONTEXT> = None;
        loop {
            let c = CertEnumCertificatesInStore(almacen, prev);
            if c.is_null() {
                return None;
            }
            let mut tam = 0u32;
            // Guardada: CERT_KEY_PROV_INFO_PROP_ID. Solo en memoria (PKCS12_NO_PERSIST_KEY): CERT_NCRYPT_KEY_HANDLE_PROP_ID.
            let tiene = CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, None, &mut tam).is_ok()
                || CertGetCertificateContextProperty(c, CERT_NCRYPT_KEY_HANDLE_PROP_ID, None, &mut tam).is_ok();
            if tiene {
                return Some(CertDuplicateCertificateContext(Some(c)));
            }
            prev = Some(c);
        }
    }

    unsafe fn desde_cert(cert: *const CERT_CONTEXT, almacen: HCERTSTORE) -> Result<Self, Error> {
        // Llave solo en memoria (PKCS12_NO_PERSIST_KEY): el identificador está en la propiedad del certificado
        // y lo libera Windows al cerrar el certificado.
        let mut h: usize = 0;
        let mut tam = std::mem::size_of::<usize>() as u32;
        if CertGetCertificateContextProperty(cert, CERT_NCRYPT_KEY_HANDLE_PROP_ID, Some(&mut h as *mut usize as *mut c_void), &mut tam).is_ok() && h != 0 {
            return Ok(Self { cert, llave: NCRYPT_KEY_HANDLE(h), liberar_llave: false, almacen });
        }
        let mut llave = HCRYPTPROV_OR_NCRYPT_KEY_HANDLE(0);
        let mut spec = CERT_KEY_SPEC(0);
        let mut liberar = BOOL(0);
        let r = CryptAcquireCertificatePrivateKey(
            cert,
            CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
            None,
            &mut llave,
            Some(&mut spec),
            Some(&mut liberar),
        );
        if let Err(e) = r {
            let _ = CertFreeCertificateContext(Some(cert));
            let _ = CertCloseStore(almacen, 0);
            return Err(err_win("No se pudo abrir la llave privada en Windows", e));
        }
        Ok(Self { cert, llave: NCRYPT_KEY_HANDLE(llave.0), liberar_llave: liberar.as_bool(), almacen })
    }

    /// Huella SHA-1 del certificado (la que muestra Windows), para volver a abrirlo después.
    pub fn huella(&self) -> String {
        unsafe {
            let mut buf = [0u8; 20];
            let mut tam = 20u32;
            if CertGetCertificateContextProperty(self.cert, CERT_HASH_PROP_ID, Some(buf.as_mut_ptr() as *mut c_void), &mut tam).is_err() {
                return String::new();
            }
            buf[..tam as usize].iter().map(|b| format!("{b:02X}")).collect()
        }
    }

    /// true si Windows dejaría exportar la llave privada (no debería).
    pub fn es_exportable(&self) -> bool {
        unsafe {
            let mut politica = 0u32;
            let mut tam = 0u32;
            let buf = std::slice::from_raw_parts_mut(&mut politica as *mut u32 as *mut u8, 4);
            if NCryptGetProperty(NCRYPT_HANDLE(self.llave.0), NCRYPT_EXPORT_POLICY_PROPERTY, Some(buf), &mut tam, windows::Win32::Security::OBJECT_SECURITY_INFORMATION(0)).is_err() {
                return false;
            }
            politica & (NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG) != 0
        }
    }

    /// Intenta sacar la llave privada en claro. Debe fallar.
    pub fn intentar_exportar(&self) -> bool {
        unsafe {
            let mut tam = 0u32;
            NCryptExportKey(self.llave, NCRYPT_KEY_HANDLE(0), BCRYPT_RSAFULLPRIVATE_BLOB, None, None, &mut tam, NCRYPT_FLAGS(0)).is_ok()
        }
    }

    /// Quita el certificado y su llave del almacén Personal (cuando el cliente lo cambia o lo retira).
    pub fn borrar_de_windows(self) -> Result<(), Error> {
        unsafe {
            let r = NCryptDeleteKey(self.llave, 0);
            let dup = CertDuplicateCertificateContext(Some(self.cert));
            let _ = CertDeleteCertificateFromStore(dup);
            std::mem::forget(self); // la llave ya se liberó con NCryptDeleteKey
            r.map_err(|e| err_win("No se pudo borrar la llave", e))
        }
    }
}

impl Firmante for LlaveWindows {
    fn firmar_rsa_sha256(&self, datos: &[u8]) -> Result<Vec<u8>, Error> {
        let hash = Sha256::digest(datos);
        let relleno = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM };
        unsafe {
            let mut tam = 0u32;
            NCryptSignHash(self.llave, Some(&relleno as *const _ as *const c_void), &hash, None, &mut tam, NCRYPT_FLAGS(BCRYPT_PAD_PKCS1.0))
                .map_err(|e| err_win("Windows no pudo firmar", e))?;
            let mut firma = vec![0u8; tam as usize];
            NCryptSignHash(self.llave, Some(&relleno as *const _ as *const c_void), &hash, Some(&mut firma), &mut tam, NCRYPT_FLAGS(BCRYPT_PAD_PKCS1.0))
                .map_err(|e| err_win("Windows no pudo firmar", e))?;
            firma.truncate(tam as usize);
            Ok(firma)
        }
    }

    fn certificado_b64(&self) -> String {
        unsafe {
            let c = &*self.cert;
            B64.encode(std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize))
        }
    }
}

impl Drop for LlaveWindows {
    fn drop(&mut self) {
        unsafe {
            if self.liberar_llave {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(self.llave.0));
            }
            let _ = CertFreeCertificateContext(Some(self.cert));
            let _ = CertCloseStore(self.almacen, 0);
        }
    }
}
