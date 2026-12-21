//! Llave en el Llavero del Mac, marcada como NO extraíble (F2-04).
//!
//! - Importar: `SecItemImport` del P12 con los atributos «permanente» y «sensible», sin «extraíble»:
//!   el Llavero no deja sacar la llave privada. Sin llavero indicado va al llavero de inicio de sesión
//!   del usuario (equivalente al almacén Personal de Windows).
//! - Firmar: `SecKeyCreateSignature` con RSA PKCS#1 v1.5 SHA-256 (igual que openssl_sign del PHP).
//! - Sin avisos propios al firmar (decisión 2026-12-20): el control de acceso lo hará el PIN de la app.

use crate::{Error, Firmante};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use core_foundation::array::{CFArray, CFArrayRef};
use core_foundation::base::{CFType, CFTypeRef, TCFType};
use core_foundation::data::{CFData, CFDataRef};
use core_foundation::string::{CFString, CFStringRef};
use security_framework::certificate::SecCertificate;
use security_framework::identity::SecIdentity;
use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};
use security_framework::key::{Algorithm, SecKey};
use security_framework::os::macos::identity::SecIdentityExt;
use security_framework::os::macos::item::ItemSearchOptionsExt;
pub use security_framework::os::macos::keychain::SecKeychain;
use security_framework_sys::base::SecKeychainRef;
use sha1::{Digest as _, Sha1};
use std::ffi::c_void;
use std::path::Path;

#[repr(C)]
struct SecItemImportExportKeyParameters {
    version: u32,
    flags: u32,
    passphrase: CFTypeRef,
    alert_title: CFStringRef,
    alert_prompt: CFStringRef,
    access_ref: *const c_void,
    key_usage: CFArrayRef,
    key_attributes: CFArrayRef,
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecAttrIsPermanent: CFStringRef;
    static kSecAttrIsSensitive: CFStringRef;
    fn SecItemImport(
        datos: CFDataRef,
        nombre: CFStringRef,
        formato: *mut u32,
        tipo: *mut u32,
        flags: u32,
        params: *const SecItemImportExportKeyParameters,
        llavero: SecKeychainRef,
        salida: *mut CFArrayRef,
    ) -> i32;
    fn SecKeychainItemDelete(item: *const c_void) -> i32;
}

fn err_os(paso: &str, st: i32) -> Error {
    let msg = security_framework::base::Error::from_code(st);
    Error::Llave(format!("{paso}: {msg} ({st})"))
}

/// Crea un llavero aparte (pruebas: no toca el llavero del usuario). Borrar el archivo lo elimina.
pub fn crear_llavero(ruta: &Path, clave: &str) -> Result<SecKeychain, Error> {
    security_framework::os::macos::keychain::CreateOptions::new()
        .password(clave)
        .create(ruta)
        .map_err(|e| err_os("No se pudo crear el llavero", e.code()))
}

pub struct LlaveMac {
    llave: SecKey,
    cert: SecCertificate,
}

impl LlaveMac {
    /// Importa un P12 al llavero indicado o, con `None`, al llavero de inicio de sesión del usuario.
    pub fn importar_p12(p12: &[u8], clave: &str, llavero: Option<&SecKeychain>) -> Result<Self, Error> {
        Self::importar_interno(p12, clave, llavero, false)
    }

    fn importar_interno(p12: &[u8], clave: &str, llavero: Option<&SecKeychain>, ya_convertido: bool) -> Result<Self, Error> {
        let datos = CFData::from_buffer(p12);
        let nombre = CFString::new("certificado.p12");
        let pass = CFString::new(clave);
        // Atributos de la llave: permanente y sensible; al NO incluir «extraíble», queda no extraíble.
        let atributos = unsafe {
            CFArray::from_CFTypes(&[CFString::wrap_under_get_rule(kSecAttrIsPermanent), CFString::wrap_under_get_rule(kSecAttrIsSensitive)])
        };
        let params = SecItemImportExportKeyParameters {
            version: 0,
            flags: 0,
            passphrase: pass.as_CFTypeRef(),
            alert_title: std::ptr::null(),
            alert_prompt: std::ptr::null(),
            access_ref: std::ptr::null(),
            key_usage: std::ptr::null(),
            key_attributes: atributos.as_concrete_TypeRef(),
        };
        let mut formato = 0u32; // desconocido: lo deduce por la extensión .p12
        let mut tipo = 0u32;
        let mut salida: CFArrayRef = std::ptr::null();
        let kc = llavero.map(|k| k.as_concrete_TypeRef()).unwrap_or(std::ptr::null_mut());
        let st = unsafe { SecItemImport(datos.as_concrete_TypeRef(), nombre.as_concrete_TypeRef(), &mut formato, &mut tipo, 0, &params, kc, &mut salida) };
        // -25264 (MAC verification failed): P12 moderno o con contraseña vacía. Se convierte en memoria al formato
        // clásico con una contraseña temporal y se intenta una sola vez más.
        if st == -25264 && !ya_convertido {
            let temporal = "asistorapp-importar";
            let compatible = crate::p12::a_formato_compatible(p12, clave, temporal)?;
            return Self::importar_interno(&compatible, temporal, llavero, true);
        }
        if st != 0 {
            return Err(err_os("No se pudo importar el P12 (revisa la contraseña)", st));
        }
        if salida.is_null() {
            return Err(Error::Llave("El P12 no trajo elementos".into()));
        }
        let elementos: CFArray<CFType> = unsafe { CFArray::wrap_under_create_rule(salida) };
        let mut identidad: Option<SecIdentity> = None;
        let mut certificado: Option<SecCertificate> = None;
        for e in elementos.iter() {
            if e.type_of() == SecIdentity::type_id() {
                identidad = Some(unsafe { SecIdentity::wrap_under_get_rule(e.as_CFTypeRef() as _) });
            } else if e.type_of() == SecCertificate::type_id() && certificado.is_none() {
                certificado = Some(unsafe { SecCertificate::wrap_under_get_rule(e.as_CFTypeRef() as _) });
            }
        }
        let identidad = match (identidad, certificado) {
            (Some(i), _) => i,
            (None, Some(c)) => {
                let llaveros: Vec<SecKeychain> = llavero.cloned().into_iter().collect();
                SecIdentity::with_certificate(&llaveros, &c).map_err(|e| err_os("El P12 no trae la llave privada del certificado", e.code()))?
            }
            _ => return Err(Error::Llave("El P12 no trae un certificado con su llave privada".into())),
        };
        Self::desde_identidad(&identidad)
    }

    /// Abre un certificado ya importado por su huella SHA-1 (hex).
    pub fn abrir_por_huella(huella_hex: &str, llavero: Option<&SecKeychain>) -> Result<Self, Error> {
        let buscada = huella_hex.to_ascii_uppercase();
        let mut opciones = ItemSearchOptions::new();
        opciones.class(ItemClass::identity()).load_refs(true).limit(Limit::All);
        if let Some(k) = llavero {
            opciones.keychains(std::slice::from_ref(k));
        }
        let resultados = opciones.search().map_err(|e| err_os("No se pudo buscar en el Llavero", e.code()))?;
        for r in resultados {
            if let SearchResult::Ref(Reference::Identity(id)) = r {
                if let Ok(c) = id.certificate() {
                    if huella_de(&c) == buscada {
                        return Self::desde_identidad(&id);
                    }
                }
            }
        }
        Err(Error::Llave("No está ese certificado en el Llavero".into()))
    }

    fn desde_identidad(identidad: &SecIdentity) -> Result<Self, Error> {
        let llave = identidad.private_key().map_err(|e| err_os("No se pudo abrir la llave privada en el Llavero", e.code()))?;
        let cert = identidad.certificate().map_err(|e| err_os("No se pudo leer el certificado", e.code()))?;
        Ok(Self { llave, cert })
    }

    pub fn huella(&self) -> String {
        huella_de(&self.cert)
    }

    /// true si el Llavero dejaría sacar la llave privada (no debería).
    pub fn es_exportable(&self) -> bool {
        self.llave.external_representation().is_some()
    }

    /// Quita la llave y el certificado del Llavero.
    pub fn borrar_del_llavero(self) -> Result<(), Error> {
        unsafe {
            let st = SecKeychainItemDelete(self.llave.as_CFTypeRef());
            if st != 0 {
                return Err(err_os("No se pudo borrar la llave", st));
            }
            let st = SecKeychainItemDelete(self.cert.as_CFTypeRef());
            if st != 0 {
                return Err(err_os("No se pudo borrar el certificado", st));
            }
        }
        Ok(())
    }
}

fn huella_de(c: &SecCertificate) -> String {
    Sha1::digest(c.to_der()).iter().map(|b| format!("{b:02X}")).collect()
}

impl Firmante for LlaveMac {
    fn firmar_rsa_sha256(&self, datos: &[u8]) -> Result<Vec<u8>, Error> {
        self.llave
            .create_signature(Algorithm::RSASignatureMessagePKCS1v15SHA256, datos)
            .map_err(|e| Error::Firma(format!("El Llavero no pudo firmar: {e}")))
    }

    fn certificado_b64(&self) -> String {
        B64.encode(self.cert.to_der())
    }
}
