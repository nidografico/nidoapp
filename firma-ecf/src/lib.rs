//! Firma XMLDSig enveloped de e-CF, igual byte por byte a `factura_ecf_firmar_documento`
//! (app/sistema/ecf-xml-helper.php).
//!
//! Pasos (los mismos del PHP):
//! 1. Leer el XML sin los textos que solo tienen espacios y quitar cualquier `ds:Signature` anterior.
//! 2. Si se pide, poner `FechaHoraFirma` (la reemplaza o la agrega al final de la raíz).
//! 3. `DigestValue` = Base64(SHA-256(C14N 1.0 inclusiva de la raíz)).
//! 4. `SignatureValue` = Base64(RSA PKCS#1 v1.5 SHA-256 sobre la C14N de `SignedInfo`).
//! 5. Serializar como `DOMDocument::saveXML()` de libxml.
//!
//! La llave no se maneja aquí: quien firma implementa [`Firmante`] (llave en memoria para pruebas;
//! más adelante el almacén de Windows o el Llavero del Mac).

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

pub mod p12;
pub mod x509;
#[cfg(windows)]
pub mod windows;
#[cfg(target_os = "macos")]
pub mod macos;

pub const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const ALG_C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ALG_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";

#[derive(Debug)]
pub enum Error {
    XmlInvalido(String),
    Llave(String),
    Firma(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::XmlInvalido(m) => write!(f, "El XML a firmar no es válido: {m}"),
            Error::Llave(m) => write!(f, "La llave no es válida: {m}"),
            Error::Firma(m) => write!(f, "No se pudo firmar: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// Quien tiene la llave privada. La firma es RSA PKCS#1 v1.5 con SHA-256 sobre `datos`.
pub trait Firmante {
    fn firmar_rsa_sha256(&self, datos: &[u8]) -> Result<Vec<u8>, Error>;
    /// Certificado X.509 en Base64 (DER), sin encabezados ni saltos de línea.
    fn certificado_b64(&self) -> String;
}

/// Llave RSA en memoria (PKCS#8 PEM). Para pruebas y como respaldo cuando el sistema no admite importar el P12.
pub struct LlaveEnMemoria {
    clave: rsa::pkcs1v15::SigningKey<Sha256>,
    cert_b64: String,
}

impl LlaveEnMemoria {
    pub fn desde_pem(llave_pem: &str, cert_pem: &str) -> Result<Self, Error> {
        use rsa::pkcs8::DecodePrivateKey;
        let privada = rsa::RsaPrivateKey::from_pkcs8_pem(llave_pem).map_err(|e| Error::Llave(e.to_string()))?;
        Ok(Self {
            clave: rsa::pkcs1v15::SigningKey::<Sha256>::new(privada),
            cert_b64: cuerpo_pem(cert_pem),
        })
    }
}

impl Firmante for LlaveEnMemoria {
    fn firmar_rsa_sha256(&self, datos: &[u8]) -> Result<Vec<u8>, Error> {
        use rsa::signature::{SignatureEncoding, Signer};
        let firma = self.clave.try_sign(datos).map_err(|e| Error::Firma(e.to_string()))?;
        Ok(firma.to_vec())
    }

    fn certificado_b64(&self) -> String {
        self.cert_b64.clone()
    }
}

/// Igual que `factura_ecf_pem_body`: quita encabezados PEM y todo espacio.
pub fn cuerpo_pem(pem: &str) -> String {
    pem.lines()
        .filter(|l| !l.trim_start().starts_with("-----"))
        .flat_map(|l| l.chars())
        .filter(|c| !c.is_whitespace())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resultado {
    pub xml: String,
    pub digest_value: String,
    pub signature_value: String,
    /// Primeros 6 caracteres del `SignatureValue` (código de seguridad de la DGII).
    pub codigo_seguridad: String,
}

/// Firma un documento (e-CF, semilla, ARECF, ACECF, ANECF, RFCE).
///
/// `fecha_hora_firma`: `Some("dd-mm-aaaa hh:mm:ss")` pone ese valor en `FechaHoraFirma` (e-CF);
/// `None` firma el documento sin tocarlo (semilla). El PHP usa la hora actual: aquí se pasa explícita.
pub fn firmar_documento(xml: &str, firmante: &dyn Firmante, fecha_hora_firma: Option<&str>) -> Result<Resultado, Error> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| Error::XmlInvalido(e.to_string()))?;
    let mut raiz = Elemento::desde_roxml(doc.root_element(), &BTreeMap::new());
    raiz.quitar_firmas();

    if let Some(fh) = fecha_hora_firma {
        match raiz.buscar_mut("FechaHoraFirma") {
            Some(e) => e.hijos = vec![Nodo::Texto(fh.to_string())],
            None => raiz.hijos.push(Nodo::Elem(Elemento::nuevo("FechaHoraFirma", vec![], vec![Nodo::Texto(fh.to_string())]))),
        }
    }

    let ns_raiz = raiz.ns_en_alcance(&BTreeMap::new());
    let mut c14n_raiz = String::new();
    raiz.c14n(&BTreeMap::new(), &BTreeMap::new(), &mut c14n_raiz);
    let digest = B64.encode(Sha256::digest(c14n_raiz.as_bytes()));

    let alg = |nombre: &str, valor: &str| Elemento::nuevo(nombre, vec![("Algorithm".into(), valor.into())], vec![]);
    let referencia = Elemento::nuevo(
        "Reference",
        vec![("URI".into(), String::new())],
        vec![
            Nodo::Elem(Elemento::nuevo("Transforms", vec![], vec![Nodo::Elem(alg("Transform", ALG_ENVELOPED))])),
            Nodo::Elem(alg("DigestMethod", ALG_SHA256)),
            Nodo::Elem(Elemento::nuevo("DigestValue", vec![], vec![Nodo::Texto(digest.clone())])),
        ],
    );
    let signed_info = Elemento::nuevo(
        "SignedInfo",
        vec![],
        vec![Nodo::Elem(alg("CanonicalizationMethod", ALG_C14N)), Nodo::Elem(alg("SignatureMethod", ALG_RSA_SHA256)), Nodo::Elem(referencia)],
    );

    // C14N de SignedInfo con los namespaces que tendrá en el documento: los de la raíz + xmlns de Signature.
    let mut ns_si = ns_raiz.clone();
    ns_si.insert(String::new(), NS_DSIG.to_string());
    let mut c14n_si = String::new();
    signed_info.c14n(&ns_si, &BTreeMap::new(), &mut c14n_si);
    let firma = firmante.firmar_rsa_sha256(c14n_si.as_bytes())?;
    let signature_value = B64.encode(firma);

    let mut signature = Elemento::nuevo("Signature", vec![], vec![]);
    signature.ns_decl.push((String::new(), NS_DSIG.to_string()));
    signature.hijos = vec![
        Nodo::Elem(signed_info),
        Nodo::Elem(Elemento::nuevo("SignatureValue", vec![], vec![Nodo::Texto(signature_value.clone())])),
        Nodo::Elem(Elemento::nuevo(
            "KeyInfo",
            vec![],
            vec![Nodo::Elem(Elemento::nuevo(
                "X509Data",
                vec![],
                vec![Nodo::Elem(Elemento::nuevo("X509Certificate", vec![], vec![Nodo::Texto(firmante.certificado_b64())]))],
            ))],
        )),
    ];
    raiz.hijos.push(Nodo::Elem(signature));

    let mut salida = declaracion_libxml(xml);
    raiz.serializar_libxml(&mut salida);
    salida.push('\n');

    Ok(Resultado {
        xml: salida,
        codigo_seguridad: signature_value.chars().take(6).collect(),
        digest_value: digest,
        signature_value,
    })
}

/// Declaración XML como la escribe `saveXML()`: libxml conserva la versión y la codificación que traía el documento
/// (la semilla de la DGII llega con `encoding="utf-8"` en minúsculas). Sin declaración en la entrada: `<?xml version="1.0"?>`.
fn declaracion_libxml(xml: &str) -> String {
    let t = xml.trim_start_matches('\u{feff}');
    let decl = t.strip_prefix("<?xml").and_then(|r| r.split_once("?>")).map(|(d, _)| d).unwrap_or("");
    let valor = |nombre: &str| -> Option<String> {
        let i = decl.find(&format!("{nombre}="))? + nombre.len() + 1;
        let comilla = decl[i..].chars().next()?;
        let resto = &decl[i + 1..];
        Some(resto[..resto.find(comilla)?].to_string())
    };
    let version = valor("version").unwrap_or_else(|| "1.0".into());
    let mut s = format!("<?xml version=\"{version}\"");
    if let Some(enc) = valor("encoding") {
        s.push_str(&format!(" encoding=\"{enc}\""));
    }
    if let Some(sa) = valor("standalone") {
        s.push_str(&format!(" standalone=\"{sa}\""));
    }
    s.push_str("?>\n");
    s
}

// ---------------------------------------------------------------------------------------------
// Árbol mínimo: elementos, atributos, declaraciones de namespace y textos.

#[derive(Debug, Clone)]
enum Nodo {
    Elem(Elemento),
    Texto(String),
}

#[derive(Debug, Clone)]
struct Atributo {
    nombre: String, // como se escribe (prefijo:local)
    ns: String,     // URI del namespace ("" si no tiene)
    local: String,
    valor: String,
}

#[derive(Debug, Clone)]
struct Elemento {
    nombre: String,                 // prefijo:local o local
    ns: String,                     // URI del namespace del elemento
    local: String,
    ns_decl: Vec<(String, String)>, // (prefijo, uri) declarados aquí; prefijo "" = por defecto
    atributos: Vec<Atributo>,
    hijos: Vec<Nodo>,
}

impl Elemento {
    fn nuevo(local: &str, atributos: Vec<(String, String)>, hijos: Vec<Nodo>) -> Self {
        Elemento {
            nombre: local.to_string(),
            ns: String::new(),
            local: local.to_string(),
            ns_decl: vec![],
            atributos: atributos
                .into_iter()
                .map(|(n, v)| Atributo { nombre: n.clone(), ns: String::new(), local: n, valor: v })
                .collect(),
            hijos,
        }
    }

    fn desde_roxml(n: roxmltree::Node, ns_padre: &BTreeMap<String, String>) -> Self {
        // Declaraciones propias = namespaces en alcance que el padre no tenía (o tenía con otra URI).
        let mut en_alcance = BTreeMap::new();
        let mut ns_decl = vec![];
        for ns in n.namespaces() {
            let p = ns.name().unwrap_or("").to_string();
            if p == "xml" {
                continue;
            }
            if ns_padre.get(&p).map(String::as_str) != Some(ns.uri()) {
                ns_decl.push((p.clone(), ns.uri().to_string()));
            }
            en_alcance.insert(p, ns.uri().to_string());
        }
        let tag = n.tag_name();
        let ns = tag.namespace().unwrap_or("").to_string();
        let prefijo = if ns.is_empty() { None } else { n.lookup_prefix(&ns).filter(|p| !p.is_empty()) };
        let nombre = match prefijo {
            Some(p) => format!("{p}:{}", tag.name()),
            None => tag.name().to_string(),
        };
        let atributos = n
            .attributes()
            .map(|a| {
                let ans = a.namespace().unwrap_or("").to_string();
                let nombre = match (ans.is_empty(), n.lookup_prefix(&ans)) {
                    (false, Some(p)) if !p.is_empty() => format!("{p}:{}", a.name()),
                    _ => a.name().to_string(),
                };
                Atributo { nombre, ns: ans, local: a.name().to_string(), valor: a.value().to_string() }
            })
            .collect();
        let mut hijos = vec![];
        for h in n.children() {
            if h.is_element() {
                hijos.push(Nodo::Elem(Elemento::desde_roxml(h, &en_alcance)));
            } else if h.is_text() {
                let t = h.text().unwrap_or("");
                // DOMDocument::preserveWhiteSpace = false: se descartan los textos de solo espacios.
                if !t.chars().all(|c| matches!(c, ' ' | '\t' | '\n' | '\r')) {
                    match hijos.last_mut() {
                        Some(Nodo::Texto(prev)) => prev.push_str(t),
                        _ => hijos.push(Nodo::Texto(t.to_string())),
                    }
                }
            }
            // Comentarios e instrucciones de proceso: la C14N sin comentarios no los incluye.
        }
        Elemento { nombre, ns, local: tag.name().to_string(), ns_decl, atributos, hijos }
    }

    fn quitar_firmas(&mut self) {
        self.hijos.retain(|h| !matches!(h, Nodo::Elem(e) if e.ns == NS_DSIG && e.local == "Signature"));
        for h in &mut self.hijos {
            if let Nodo::Elem(e) = h {
                e.quitar_firmas();
            }
        }
    }

    fn buscar_mut(&mut self, local: &str) -> Option<&mut Elemento> {
        for h in &mut self.hijos {
            if let Nodo::Elem(e) = h {
                if e.local == local {
                    return Some(e);
                }
                if let Some(x) = e.buscar_mut(local) {
                    return Some(x);
                }
            }
        }
        None
    }

    fn ns_en_alcance(&self, padre: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        let mut m = padre.clone();
        for (p, u) in &self.ns_decl {
            m.insert(p.clone(), u.clone());
        }
        m
    }

    /// C14N 1.0 inclusiva, sin comentarios (`DOMNode::C14N(false, false)`).
    /// `ns_padre`: namespaces en alcance del padre; `ns_impresos`: los ya escritos por el ancestro de salida.
    fn c14n(&self, ns_padre: &BTreeMap<String, String>, ns_impresos: &BTreeMap<String, String>, out: &mut String) {
        let alcance = self.ns_en_alcance(ns_padre);
        let mut impresos = ns_impresos.clone();
        out.push('<');
        out.push_str(&self.nombre);
        // Namespaces ordenados por prefijo (el de por defecto primero, BTreeMap ordena "" antes).
        for (p, u) in &alcance {
            let anterior = ns_impresos.get(p).map(String::as_str);
            let toca = if p.is_empty() { anterior.unwrap_or("") != u } else { anterior != Some(u.as_str()) };
            if toca {
                if p.is_empty() {
                    out.push_str(" xmlns=\"");
                } else {
                    out.push_str(" xmlns:");
                    out.push_str(p);
                    out.push_str("=\"");
                }
                escapar_atributo_c14n(u, out);
                out.push('"');
                impresos.insert(p.clone(), u.clone());
            }
        }
        // xmlns="" cuando el ancestro escribió un namespace por defecto y aquí no hay ninguno.
        if !alcance.contains_key("") && ns_impresos.get("").map_or(false, |u| !u.is_empty()) {
            out.push_str(" xmlns=\"\"");
            impresos.insert(String::new(), String::new());
        }
        let mut atributos: Vec<&Atributo> = self.atributos.iter().collect();
        atributos.sort_by(|a, b| (a.ns.as_str(), a.local.as_str()).cmp(&(b.ns.as_str(), b.local.as_str())));
        for a in atributos {
            out.push(' ');
            out.push_str(&a.nombre);
            out.push_str("=\"");
            escapar_atributo_c14n(&a.valor, out);
            out.push('"');
        }
        out.push('>');
        for h in &self.hijos {
            match h {
                Nodo::Texto(t) => escapar_texto_c14n(t, out),
                Nodo::Elem(e) => e.c14n(&alcance, &impresos, out),
            }
        }
        out.push_str("</");
        out.push_str(&self.nombre);
        out.push('>');
    }

    /// Como `DOMDocument::saveXML()` (libxml2, codificación UTF-8, sin sangría).
    fn serializar_libxml(&self, out: &mut String) {
        out.push('<');
        out.push_str(&self.nombre);
        for (p, u) in &self.ns_decl {
            if p.is_empty() {
                out.push_str(" xmlns=\"");
            } else {
                out.push_str(" xmlns:");
                out.push_str(p);
                out.push_str("=\"");
            }
            escapar_atributo_libxml(u, out);
            out.push('"');
        }
        for a in &self.atributos {
            out.push(' ');
            out.push_str(&a.nombre);
            out.push_str("=\"");
            escapar_atributo_libxml(&a.valor, out);
            out.push('"');
        }
        if self.hijos.is_empty() {
            out.push_str("/>");
            return;
        }
        out.push('>');
        for h in &self.hijos {
            match h {
                Nodo::Texto(t) => escapar_texto_libxml(t, out),
                Nodo::Elem(e) => e.serializar_libxml(out),
            }
        }
        out.push_str("</");
        out.push_str(&self.nombre);
        out.push('>');
    }
}

fn escapar_texto_c14n(t: &str, out: &mut String) {
    for c in t.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
}

fn escapar_atributo_c14n(t: &str, out: &mut String) {
    for c in t.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
}

fn escapar_texto_libxml(t: &str, out: &mut String) {
    for c in t.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            _ => out.push(c),
        }
    }
}

fn escapar_atributo_libxml(t: &str, out: &mut String) {
    for c in t.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            _ => out.push(c),
        }
    }
}
