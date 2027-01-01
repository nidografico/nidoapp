// Firma e-CF con el certificado guardado en ESTA computadora (F2, decisiones del 20-dic-2026):
// - El P12 entra al almacén del sistema (Windows: Personal del usuario; Mac: llavero de inicio de sesión) como NO
//   exportable. La app solo recuerda su huella en certificado.json. Nunca se guarda ni se envía el P12 ni su contraseña.
// - Cargar y quitar el certificado: SOLO desde la ventana local «certificado» (ui/certificado.html). El panel (servidor)
//   no puede: esos comandos no están en su capacidad (escritorio-helper.php) y además aquí se revisa la ventana.
// - Firmar: el panel sí puede pedirlo, pero solo documentos de la DGII (raíces de RAICES). Cada firma queda en
//   firmas.log (fecha, raíz, e-NCF, huella SHA-256 del resultado y página que la pidió).
// - Un certificado POR EMPRESA (20-dic-2026, pedido de Erick): certificado.json = { pin, certs: { "<RNC>": { huella,
//   nombre } } }. Cada pedido del panel dice el RNC de la empresa (`empresa`) y se firma solo con el suyo; si esa empresa
//   no tiene certificado en esta PC, no se firma. Un solo PIN para la app: para agregar otro certificado se pide el PIN
//   actual (quien tenga el P12 de otra empresa no puede firmar con los demás). Los certificados cargados antes, sin
//   empresa, se quitan y se vuelven a cargar.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::{fs, io::Write, path::PathBuf};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

const RAICES: &[&str] = &["ECF", "SemillaModel", "ARECF", "ACECF", "ANECF", "RFCE"];
const VENTANA: &str = "certificado";

/// Empresa para la que se abrió la ventana «Certificado» (RNC, nombre). La pone el panel al pulsar «Administrar».
static EMPRESA_VENTANA: Mutex<Option<(String, String)>> = Mutex::new(None);

/// RNC de 9 u 11 dígitos (se quitan guiones y espacios).
pub(crate) fn rnc_valido(rnc: &str) -> Result<String, String> {
    let d: String = rnc.chars().filter(|c| c.is_ascii_digit()).collect();
    if matches!(d.len(), 9 | 11) && d.len() == rnc.chars().filter(|c| !matches!(c, '-' | ' ')).count() {
        Ok(d)
    } else {
        Err("La empresa no tiene un RNC válido (9 u 11 dígitos). Regístralo en la configuración fiscal.".into())
    }
}

fn empresa_ventana() -> Option<(String, String)> {
    EMPRESA_VENTANA.lock().ok().and_then(|g| g.clone())
}

fn carpeta(app: &AppHandle) -> Result<PathBuf, String> {
    let d = app.path().app_config_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    Ok(d)
}

pub(crate) fn leer_guardado(app: &AppHandle) -> Value {
    carpeta(app)
        .ok()
        .and_then(|d| fs::read_to_string(d.join("certificado.json")).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({}))
}

pub(crate) fn escribir_guardado(app: &AppHandle, v: &Value) -> Result<(), String> {
    fs::write(carpeta(app)?.join("certificado.json"), v.to_string()).map_err(|e| e.to_string())
}

/// Lo guardado, sin certificados de la versión anterior (sin empresa): esos se quitan del sistema (decisión 20-dic-2026).
fn guardado(app: &AppHandle) -> Value {
    let mut g = leer_guardado(app);
    if let Some(vieja) = g.get("huella").and_then(|v| v.as_str()).map(String::from) {
        if !huella_en_uso(&g, &vieja, "") {
            if let Ok(l) = abrir(&vieja) {
                let _ = borrar(l);
            }
        }
        if let Some(o) = g.as_object_mut() {
            o.remove("huella");
        }
        let _ = escribir_guardado(app, &g);
    }
    g
}

fn certs(g: &Value) -> Map<String, Value> {
    g.get("certs").and_then(|c| c.as_object()).cloned().unwrap_or_default()
}

/// ¿Otra empresa (distinta de `salvo`) usa este mismo certificado? (un delegado puede firmar por varios RNC)
fn huella_en_uso(g: &Value, huella: &str, salvo: &str) -> bool {
    certs(g).iter().any(|(rnc, e)| rnc != salvo && e.get("huella").and_then(|v| v.as_str()) == Some(huella))
}

pub(crate) fn huella_de(app: &AppHandle, rnc: &str) -> Option<String> {
    certs(&guardado(app)).get(rnc).and_then(|e| e.get("huella")).and_then(|v| v.as_str()).filter(|h| h.len() == 40).map(String::from)
}

/// Huella del certificado de esa empresa, o el motivo por el que no se puede firmar.
fn huella_exigida(app: &AppHandle, empresa: &str) -> Result<String, String> {
    let rnc = rnc_valido(empresa)?;
    huella_de(app, &rnc).ok_or_else(|| format!("La empresa con RNC {rnc} no tiene certificado en esta computadora. Cárgalo en «Certificado» desde esa empresa."))
}

/// Para pin.rs (reglas de firma automática): la misma revisión de ventana local.
pub(crate) fn exigir_ventana_local_pub(w: &tauri::WebviewWindow) -> Result<(), String> {
    exigir_ventana_local(w)
}

/// Solo la ventana local «certificado» puede cargar o quitar el certificado.
fn exigir_ventana_local(w: &tauri::WebviewWindow) -> Result<(), String> {
    let url = w.url().map_err(|e| e.to_string())?;
    let local = matches!(url.scheme(), "tauri") || url.host_str() == Some("tauri.localhost");
    if w.label() != VENTANA || !local {
        return Err("El certificado solo se puede cargar o quitar desde la pantalla de la app.".into());
    }
    Ok(())
}

#[cfg(windows)]
type Llave = firma_ecf::windows::LlaveWindows;
#[cfg(target_os = "macos")]
type Llave = firma_ecf::macos::LlaveMac;

#[cfg(windows)]
fn importar(p12: &[u8], clave: &str) -> Result<Llave, String> {
    Llave::importar_p12(p12, clave, true).map_err(|e| e.to_string())
}
#[cfg(target_os = "macos")]
fn importar(p12: &[u8], clave: &str) -> Result<Llave, String> {
    Llave::importar_p12(p12, clave, None).map_err(|e| e.to_string())
}

#[cfg(windows)]
fn abrir(huella: &str) -> Result<Llave, String> {
    Llave::abrir_por_huella(huella).map_err(|e| e.to_string())
}
#[cfg(target_os = "macos")]
fn abrir(huella: &str) -> Result<Llave, String> {
    Llave::abrir_por_huella(huella, None).map_err(|e| e.to_string())
}

#[cfg(windows)]
fn borrar(l: Llave) -> Result<(), String> {
    l.borrar_de_windows().map_err(|e| e.to_string())
}
#[cfg(target_os = "macos")]
fn borrar(l: Llave) -> Result<(), String> {
    l.borrar_del_llavero().map_err(|e| e.to_string())
}

/// Datos públicos del certificado (sujeto, vencimiento) leídos del propio X.509.
fn datos_publicos(cert_b64: &str) -> Value {
    let der = B64.decode(cert_b64).unwrap_or_default();
    json!({ "sujeto": firma_ecf::x509::sujeto_cn(&der).unwrap_or_default(), "vence": firma_ecf::x509::vence(&der).unwrap_or_default() })
}

/// Abre la ventana «Certificado» para la empresa activa del panel (su RNC y nombre). Sin RNC válido, la ventana solo
/// muestra los certificados guardados y no deja cargar.
#[tauri::command]
pub async fn abrir_certificado(app: AppHandle, empresa: Option<String>, nombre: Option<String>) -> Result<(), String> {
    let e = empresa.as_deref().and_then(|r| rnc_valido(r).ok()).map(|r| (r, nombre.unwrap_or_default().chars().take(120).collect::<String>()));
    if let Ok(mut g) = EMPRESA_VENTANA.lock() {
        *g = e;
    }
    if let Some(w) = app.get_webview_window(VENTANA) {
        let _ = w.eval("window.recargar && window.recargar()");
        let _ = w.unminimize();
        let _ = w.set_focus();
        return Ok(());
    }
    WebviewWindowBuilder::new(&app, VENTANA, WebviewUrl::App("certificado.html".into()))
        .title("Certificado digital en esta computadora")
        .inner_size(540.0, 680.0)
        .min_inner_size(440.0, 480.0)
        .center()
        .build()
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub fn cerrar_certificado(app: AppHandle) {
    if let Some(w) = app.get_webview_window(VENTANA) {
        let _ = w.close();
    }
}

/// Datos públicos del certificado de esa huella (nunca la llave).
fn estado_huella(huella: &str) -> Value {
    match abrir(huella) {
        Ok(l) => {
            use firma_ecf::Firmante;
            let mut d = datos_publicos(&l.certificado_b64());
            d["tiene"] = json!(true);
            d["huella"] = json!(huella);
            d["exportable"] = json!(l.es_exportable());
            d
        }
        Err(e) => json!({ "tiene": false, "error": format!("El certificado guardado ya no está en el sistema: {e}") }),
    }
}

/// Lo que el panel puede saber del certificado de UNA empresa (su RNC): si hay y sus datos públicos.
#[tauri::command]
pub fn cert_estado(app: AppHandle, empresa: Option<String>) -> Value {
    let Some(rnc) = empresa.as_deref().and_then(|r| rnc_valido(r).ok()) else {
        return json!({ "tiene": false, "error": "Falta el RNC de la empresa." });
    };
    let mut d = match huella_de(&app, &rnc) {
        Some(h) => estado_huella(&h),
        None => json!({ "tiene": false }),
    };
    d["rnc"] = json!(rnc);
    d["pin"] = crate::pin::pin_estado(app.clone());
    d
}

/// Todo lo que muestra la ventana local: la empresa para la que se abrió, su certificado y los de las demás empresas.
#[tauri::command]
pub fn cert_ventana(app: AppHandle, window: tauri::WebviewWindow) -> Result<Value, String> {
    exigir_ventana_local(&window)?;
    let g = guardado(&app);
    let lista: Vec<Value> = certs(&g)
        .iter()
        .map(|(rnc, e)| {
            let mut d = estado_huella(e.get("huella").and_then(|v| v.as_str()).unwrap_or(""));
            d["rnc"] = json!(rnc);
            d["nombre"] = e.get("nombre").cloned().unwrap_or(json!(""));
            d
        })
        .collect();
    let emp = empresa_ventana();
    let actual = emp.as_ref().and_then(|(rnc, _)| lista.iter().find(|c| c["rnc"] == json!(rnc)).cloned());
    Ok(json!({
        "empresa": emp.map(|(rnc, nombre)| json!({ "rnc": rnc, "nombre": nombre })),
        "actual": actual,
        "certs": lista,
        "pin": crate::pin::pin_estado(app.clone()),
    }))
}

/// ZIP renombrado a .p12 (20-dic-2026: así llegan algunos certificados): se abre en memoria y se devuelven los .p12/.pfx
/// que trae. Nada se escribe en disco. Si no es un ZIP, devuelve el archivo tal cual.
fn desempacar(datos: Vec<u8>) -> Result<Vec<Vec<u8>>, String> {
    if !datos.starts_with(b"PK\x03\x04") {
        if let Some(e) = no_es_certificado(&datos) {
            return Err(e);
        }
        return Ok(vec![datos]);
    }
    const MAX: u64 = 1024 * 1024; // un certificado pesa pocos KB
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(datos)).map_err(|e| format!("El archivo es un ZIP, pero no se pudo abrir: {e}"))?;
    if zip.len() > 50 {
        return Err("El archivo es un ZIP con demasiados archivos; descomprímelo y carga el .p12 que trae.".into());
    }
    let (mut certs, mut sin_llave, mut office) = (Vec::new(), false, "");
    for i in 0..zip.len() {
        let mut f = zip.by_index(i).map_err(|e| format!("No se pudo leer el ZIP: {e}"))?;
        let nombre = f.name().to_lowercase();
        if f.is_dir() || nombre.starts_with("__macosx/") {
            continue;
        }
        // Un documento de Office (.xlsx, .docx, .pptx) por dentro también es un ZIP
        if nombre.starts_with("xl/") {
            office = "de Excel";
        } else if nombre.starts_with("word/") {
            office = "de Word";
        } else if nombre.starts_with("ppt/") {
            office = "de PowerPoint";
        }
        if nombre.ends_with(".p12") || nombre.ends_with(".pfx") {
            if f.size() > MAX {
                return Err("El .p12 dentro del ZIP es demasiado grande para ser un certificado.".into());
            }
            let mut b = Vec::new();
            std::io::Read::read_to_end(&mut std::io::Read::take(&mut f, MAX + 1), &mut b).map_err(|e| format!("No se pudo leer el ZIP: {e}"))?;
            if b.len() as u64 > MAX {
                return Err("El .p12 dentro del ZIP es demasiado grande para ser un certificado.".into());
            }
            certs.push(b);
        } else if [".cer", ".crt", ".pem", ".der"].iter().any(|x| nombre.ends_with(x)) {
            sin_llave = true;
        }
    }
    if certs.is_empty() && !office.is_empty() {
        return Err(format!("Este archivo es un documento {office} con otro nombre, no un certificado. Busca el .p12 o .pfx que te entregó tu autoridad certificadora (por ejemplo, en el correo con que te lo enviaron)."));
    }
    if certs.is_empty() {
        return Err(if sin_llave {
            "El archivo es un ZIP que trae el certificado, pero no la llave privada (no hay .p12 ni .pfx adentro). Sin la llave no se puede firmar: pide el .p12 a tu autoridad certificadora o expórtalo desde la computadora donde se generó.".into()
        } else {
            "El archivo es un ZIP y no trae ningún certificado .p12 o .pfx.".into()
        });
    }
    Ok(certs)
}

/// Reconoce archivos que claramente no son un .p12 (21-dic-2026: a la madre le pasó con un Excel renombrado).
/// Un .p12 es DER: empieza con 0x30 (SEQUENCE). Devuelve el motivo en palabras, o None si puede ser un certificado.
fn no_es_certificado(d: &[u8]) -> Option<String> {
    let fin = " Busca el .p12 o .pfx que te entregó tu autoridad certificadora.";
    let que = if d.starts_with(b"%PDF") {
        "un PDF"
    } else if d.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        "un documento de Office antiguo (Excel o Word)"
    } else if d.starts_with(b"\x89PNG") || d.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "una imagen"
    } else if d.starts_with(b"-----BEGIN") || d.starts_with(b"\xEF\xBB\xBF-----BEGIN") {
        return Some("Este archivo es un certificado en texto (PEM), sin la llave privada en el formato que se necesita. Carga el .p12 o .pfx, que trae el certificado y su llave juntos.".into());
    } else if d.starts_with(b"Rar!") || d.starts_with(b"7z\xBC\xAF") {
        return Some("Este archivo está comprimido (RAR o 7z). Descomprímelo y carga el .p12 o .pfx que trae.".into());
    } else if d.is_empty() {
        return Some("El archivo está vacío.".into());
    } else if d[0] != 0x30 {
        "otro tipo de archivo"
    } else {
        return None;
    };
    Some(format!("Este archivo es {que}, no un certificado.{fin}"))
}

/// Importa el archivo elegido: un .p12/.pfx, o el que venga dentro de un ZIP (prueba cada uno con la contraseña).
fn importar_archivo(datos: Vec<u8>, clave: &str) -> Result<Llave, String> {
    let mut ultimo = String::new();
    for p12 in desempacar(datos)? {
        match importar(&p12, clave) {
            Ok(l) => return Ok(l),
            Err(e) => ultimo = e,
        }
    }
    Err(ultimo)
}

/// Quita del sistema un certificado si ninguna otra empresa lo usa.
fn quitar_si_libre(g: &Value, huella: &str, salvo: &str) {
    if !huella_en_uso(g, huella, salvo) {
        if let Ok(l) = abrir(huella) {
            let _ = borrar(l);
        }
    }
}

/// Carga el certificado de la empresa de la ventana. El primero crea el PIN de la app; los demás piden el PIN actual.
#[tauri::command]
pub fn cert_importar(app: AppHandle, window: tauri::WebviewWindow, p12_b64: String, clave: String, pin: String) -> Result<Value, String> {
    exigir_ventana_local(&window)?;
    let (rnc, nombre) = empresa_ventana().ok_or("Abre «Administrar» desde la empresa a la que pertenece el certificado (con su RNC registrado).")?;
    // El PIN se revisa antes de tocar el almacén (decisión 20-dic-2026).
    let ya_hay_pin = guardado(&app).get("pin").is_some() && !certs(&guardado(&app)).is_empty();
    let registro_pin = if ya_hay_pin {
        crate::pin::verificar(&app, &pin)?;
        None
    } else {
        Some(crate::pin::nuevo_registro(&pin)?)
    };
    let p12 = B64.decode(p12_b64.trim()).map_err(|_| "El archivo no se pudo leer".to_string())?;
    let nueva = importar_archivo(p12, &clave)?;
    if nueva.es_exportable() {
        let _ = borrar(nueva);
        return Err("El sistema dejó la llave exportable; no se guardó. Avísale a soporte.".into());
    }
    let huella = nueva.huella();
    let mut g = guardado(&app); // otra vez: verificar el PIN pudo anotar intentos
    // Si esta empresa tenía otro certificado, se quita del sistema (salvo que otra empresa lo use).
    if let Some(vieja) = certs(&g).get(&rnc).and_then(|e| e.get("huella")).and_then(|v| v.as_str()).filter(|h| *h != huella) {
        quitar_si_libre(&g, vieja, &rnc);
    }
    let mut lista = certs(&g);
    lista.insert(rnc.clone(), json!({ "huella": huella, "nombre": nombre }));
    g["certs"] = Value::Object(lista);
    if let Some(r) = registro_pin {
        g["pin"] = r;
    }
    escribir_guardado(&app, &g)?;
    // Quien acaba de cargar el certificado con su contraseña y su PIN queda autorizado (según su regla).
    crate::pin::autorizar_ahora(&app);
    crate::offline::al_verificar_pin(&app, &pin); // F9-02: abre (o cifra con este PIN) la copia local
    cert_ventana(app, window)
}

/// Quita el certificado de una empresa, o todos (y el PIN) con `todos`: así se empieza de nuevo si se olvidó el PIN.
#[tauri::command]
pub fn cert_borrar(app: AppHandle, window: tauri::WebviewWindow, empresa: Option<String>, todos: Option<bool>) -> Result<Value, String> {
    exigir_ventana_local(&window)?;
    let mut g = guardado(&app);
    if todos.unwrap_or(false) {
        for e in certs(&g).values() {
            if let Some(h) = e.get("huella").and_then(|v| v.as_str()) {
                if let Ok(l) = abrir(h) {
                    let _ = borrar(l);
                }
            }
        }
        let _ = fs::remove_file(carpeta(&app)?.join("certificado.json"));
        crate::pin::pin_bloquear(app.clone());
        return cert_ventana(app, window);
    }
    let rnc = rnc_valido(empresa.as_deref().unwrap_or(""))?;
    let mut lista = certs(&g);
    if let Some(h) = lista.get(&rnc).and_then(|e| e.get("huella")).and_then(|v| v.as_str()).map(String::from) {
        quitar_si_libre(&g, &h, &rnc);
    }
    lista.remove(&rnc);
    if lista.is_empty() {
        // Sin certificados no queda nada que proteger: el próximo crea su PIN.
        let _ = fs::remove_file(carpeta(&app)?.join("certificado.json"));
        crate::pin::pin_bloquear(app.clone());
    } else {
        g["certs"] = Value::Object(lista);
        escribir_guardado(&app, &g)?;
    }
    cert_ventana(app, window)
}

/// Firma un XML del portal de la DGII (postulación, declaración jurada) y lo guarda en Descargas. Solo desde la ventana
/// local «Certificado» (decisión del 20-dic-2026): el panel web no puede pedir firmas de documentos que no son fiscales.
/// Nunca documentos fiscales (esos solo en su flujo), ni con DOCTYPE, ni ya firmados.
#[tauri::command]
pub async fn cert_firmar_portal(app: AppHandle, window: tauri::WebviewWindow, nombre: String, xml: String) -> Result<Value, String> {
    exigir_ventana_local(&window)?;
    tauri::async_runtime::spawn_blocking(move || {
        if xml.len() > 2 * 1024 * 1024 {
            return Err("El archivo pesa más de 2 MB.".to_string());
        }
        if xml.contains("<!DOCTYPE") || xml.contains("<!doctype") {
            return Err("El archivo trae DOCTYPE: no se firma.".into());
        }
        let raiz = raiz_de(&xml)?;
        let fiscales = ["ECF", "RFCE", "ARECF", "ACECF", "ANECF", "SEMILLAMODEL", "SEMILLA"];
        if fiscales.contains(&raiz.to_uppercase().as_str()) {
            return Err("Aquí solo se firman los XML del portal de la DGII (postulación o declaración jurada). Los comprobantes se firman en su propia pantalla.".into());
        }
        let doc = roxmltree::Document::parse(&xml).map_err(|e| e.to_string())?;
        if doc.descendants().any(|n| n.has_tag_name((firma_ecf::NS_DSIG, "Signature"))) {
            return Err("El archivo ya está firmado.".into());
        }
        let (rnc, _) = empresa_ventana().ok_or("Abre «Administrar» desde la empresa del certificado.")?;
        let huella = huella_exigida(&app, &rnc)?;
        crate::pin::asegurar_local(&app, "Firmar un archivo del portal de la DGII")?;
        let llave = abrir(&huella)?;
        let r = firma_ecf::firmar_documento(&xml, &llave, None).map_err(|e| e.to_string())?;
        let base: String = nombre
            .trim_end_matches(".xml")
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .take(60)
            .collect();
        let base = if base.is_empty() { "postulacion".to_string() } else { base };
        let dir = app.path().download_dir().map_err(|e| e.to_string())?;
        let mut ruta = dir.join(format!("{base}-firmado.xml"));
        let mut n = 2;
        while ruta.exists() {
            ruta = dir.join(format!("{base}-firmado-{n}.xml"));
            n += 1;
        }
        fs::write(&ruta, r.xml.as_bytes()).map_err(|e| format!("No se pudo guardar: {e}"))?;
        anotar(
            &app,
            json!({
                "fecha": ahora(),
                "raiz": raiz,
                "portal": ruta.to_string_lossy(),
                "sha256": Sha256::digest(r.xml.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>(),
                "origen": "ventana local",
            }),
        );
        Ok(json!({ "ruta": ruta.to_string_lossy() }))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// El documento debe llevar la firma del certificado de esta computadora (y no otro). Se compara el certificado del
/// KeyInfo con el del almacén; la firma en sí la valida la DGII y el servidor.
pub(crate) fn exigir_firmado_aqui(app: &AppHandle, empresa: &str, xml: &str) -> Result<(), String> {
    use firma_ecf::Firmante;
    let raiz = raiz_de(xml)?;
    if !RAICES.contains(&raiz.as_str()) {
        return Err(format!("La app solo envía documentos de la DGII, no «{raiz}»."));
    }
    let doc = roxmltree::Document::parse(xml).map_err(|e| e.to_string())?;
    let cert_doc: String = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name((firma_ecf::NS_DSIG, "Signature")))
        .and_then(|s| s.descendants().find(|n| n.has_tag_name((firma_ecf::NS_DSIG, "X509Certificate"))))
        .and_then(|n| n.text())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let huella = huella_exigida(app, empresa)?;
    let propio = abrir(&huella)?.certificado_b64();
    if cert_doc.is_empty() || cert_doc != propio {
        return Err("Ese documento no está firmado con el certificado de esta empresa en esta computadora: no se envía.".into());
    }
    Ok(())
}

pub(crate) fn anotar_envio(app: &AppHandle, servicio: &str, archivo: &str, http: u16, origen: &str) {
    anotar(app, json!({ "fecha": ahora(), "envio": servicio, "archivo": archivo, "http": http, "origen": origen }));
}

fn raiz_de(xml: &str) -> Result<String, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("El XML no es válido: {e}"))?;
    Ok(doc.root_element().tag_name().name().to_string())
}

fn encf_de(xml: &str) -> String {
    roxmltree::Document::parse(xml)
        .ok()
        .and_then(|d| d.descendants().find(|n| n.has_tag_name("eNCF")).and_then(|n| n.text().map(String::from)))
        .unwrap_or_default()
}

fn anotar(app: &AppHandle, linea: Value) {
    if let Ok(d) = carpeta(app) {
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(d.join("firmas.log")) {
            let _ = writeln!(f, "{linea}");
        }
    }
}

/// Firma un documento de la DGII con el certificado de esta computadora.
/// `fecha_hora_firma`: «dd-mm-aaaa hh:mm:ss» para un e-CF (si falta, la hora actual de esta computadora); ninguna para la semilla.
// async + hilo aparte: si falta el PIN, se espera a que lo escriban en su ventana sin trabar la app.
#[tauri::command]
pub async fn firmar_ecf(app: AppHandle, webview: tauri::Webview, empresa: String, xml: String, fecha_hora_firma: Option<String>) -> Result<Value, String> {
    let origen = webview.url().map(|u| u.origin().ascii_serialization()).unwrap_or_default();
    let r = tauri::async_runtime::spawn_blocking(move || firmar_interno(&app, &empresa, &xml, fecha_hora_firma, &origen))
        .await
        .map_err(|e| e.to_string())??;
    Ok(json!({
        "xml": r.xml,
        "signature_value": r.signature_value,
        "codigo_seguridad": r.codigo_seguridad,
        "fecha_hora_firma": r.fecha_hora_firma,
    }))
}

pub(crate) struct Firmado {
    pub xml: String,
    pub raiz: String,
    pub signature_value: String,
    pub codigo_seguridad: String,
    pub fecha_hora_firma: Option<String>,
}

/// Única puerta a la llave: revisa la raíz (RAICES), firma y anota en firmas.log. La usan firmar_ecf y dgii.rs.
pub(crate) fn firmar_interno(app: &AppHandle, empresa: &str, xml: &str, fecha_hora_firma: Option<String>, origen: &str) -> Result<Firmado, String> {
    let raiz = raiz_de(xml)?;
    if !RAICES.contains(&raiz.as_str()) {
        anotar(app, json!({ "fecha": ahora(), "rechazado": raiz, "origen": origen }));
        return Err(format!("La app solo firma documentos de la DGII (e-CF, semilla y acuses), no «{raiz}»."));
    }
    let huella = huella_exigida(app, empresa)?;
    // 22-dic-2026 (carta INDOTEL): solo se firma lo que es de la empresa del certificado
    if let Err(e) = rnc_del_documento_es(&raiz, xml, empresa) {
        anotar(app, json!({ "fecha": ahora(), "rechazado": raiz, "motivo": e, "empresa": empresa, "origen": origen }));
        return Err(e);
    }
    let remoto = origen.starts_with("http");
    match raiz.as_str() {
        "ANECF" => crate::pin::pedir_pin(app, "Anular e-NCF ante la DGII")?,
        // 27-dic-2026 (Erick: «el paso 3 pide el PIN cada vez; si ya se marcó firma automática debe firmar sin PIN»): la
        // aprobación comercial sigue la regla de firma automática que escogió el dueño, como los e-CF. Anular sigue con PIN.
        "SemillaModel" => crate::pin::asegurar_semilla(app)?,
        // 24-dic-2026 (decisión de Erick): el acuse de recibo se firma sin PIN mientras la app esté abierta. Solo dice «recibí
        // tu factura» (no sirve para facturar ni anular) y la DGII lo exige en segundos, a cualquier hora (bares de noche).
        // El RNC del comprador ya se comprobó arriba: solo acuses de la empresa de este certificado.
        "ARECF" => {}
        _ if remoto => crate::pin::asegurar_autorizado(app, &motivo_de(&raiz, xml))?,
        _ => crate::pin::asegurar_local(app, &motivo_de(&raiz, xml))?,
    }
    let llave = abrir(&huella)?;
    let fh = match (raiz.as_str(), fecha_hora_firma) {
        ("ECF", Some(f)) => Some(f),
        ("ECF", None) => Some(ahora()),
        _ => None,
    };
    let r = firma_ecf::firmar_documento(xml, &llave, fh.as_deref()).map_err(|e| e.to_string())?;
    anotar(
        app,
        json!({
            "fecha": ahora(),
            "raiz": raiz,
            "encf": encf_de(xml),
            "empresa": empresa,
            "sha256": Sha256::digest(r.xml.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "origen": origen,
        }),
    );
    Ok(Firmado { xml: r.xml, raiz, signature_value: r.signature_value, codigo_seguridad: r.codigo_seguridad, fecha_hora_firma: fh })
}

/// Dónde va el RNC de la empresa que firma en cada documento (esquemas de la DGII en app/sistema/ecf-xsd):
/// el emisor en e-CF, RFCE y ANECF; el comprador en ACECF y ARECF. La semilla no lleva RNC.
fn rnc_del_documento_es(raiz: &str, xml: &str, empresa: &str) -> Result<(), String> {
    let campos: &[&str] = match raiz {
        "ECF" | "RFCE" => &["RNCEmisor"],
        "ANECF" => &["RncEmisor"],
        "ACECF" | "ARECF" => &["RNCComprador"],
        _ => return Ok(()),
    };
    let propio = rnc_valido(empresa)?;
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("El XML no es válido: {e}"))?;
    let valor = campos
        .iter()
        .find_map(|c| doc.descendants().find(|n| n.has_tag_name(*c)).and_then(|n| n.text()))
        .map(|t| t.chars().filter(|c| c.is_ascii_digit()).collect::<String>())
        .unwrap_or_default();
    if valor.is_empty() {
        return Err(format!("El documento no dice el RNC de la empresa ({}): no se firma.", campos[0]));
    }
    if valor != propio {
        return Err(format!("El documento es del RNC {valor} y el certificado es del RNC {propio}: no se firma."));
    }
    Ok(())
}

/// Texto corto para la ventana del PIN.
fn motivo_de(raiz: &str, xml: &str) -> String {
    let encf = encf_de(xml);
    let que = match raiz {
        "ECF" => "Firmar el comprobante",
        "RFCE" => "Firmar el resumen del comprobante",
        "ARECF" => "Firmar el acuse de recibo",
        "ACECF" => "Aprobación comercial de la factura",
        _ => "Firmar un documento de la DGII",
    };
    if encf.is_empty() { que.to_string() } else { format!("{que} {encf}") }
}

/// Cambio de la regla de firma automática (lo hizo el dueño en la ventana «Certificado»).
pub(crate) fn anotar_regla(app: &AppHandle, regla_min: u64) {
    anotar(app, json!({ "fecha": ahora(), "regla_firma_min": regla_min, "origen": "ventana-certificado" }));
}

/// «dd-mm-aaaa hh:mm:ss» en la hora local de esta computadora (formato de FechaHoraFirma).
fn ahora() -> String {
    chrono::Local::now().format("%d-%m-%Y %H:%M:%S").to_string()
}

#[cfg(test)]
mod pruebas_empresas {
    use super::*;

    #[test]
    fn solo_firma_documentos_del_rnc_del_certificado() {
        let ecf = "<ECF><Encabezado><Emisor><RNCEmisor>131123456</RNCEmisor></Emisor><Comprador><RNCComprador>101000001</RNCComprador></Comprador></Encabezado></ECF>";
        assert!(rnc_del_documento_es("ECF", ecf, "131-12345-6").is_ok());
        assert!(rnc_del_documento_es("ECF", ecf, "101000001").is_err(), "un e-CF de otra empresa no se firma");
        let acecf = "<ACECF><DetalleAprobacionComercial><RNCEmisor>101000001</RNCEmisor><RNCComprador>131123456</RNCComprador></DetalleAprobacionComercial></ACECF>";
        assert!(rnc_del_documento_es("ACECF", acecf, "131123456").is_ok(), "la aprobación la firma el comprador");
        assert!(rnc_del_documento_es("ACECF", acecf, "101000001").is_err());
        let anecf = "<ANECF><Encabezado><RncEmisor>131123456</RncEmisor></Encabezado></ANECF>";
        assert!(rnc_del_documento_es("ANECF", anecf, "131123456").is_ok());
        assert!(rnc_del_documento_es("ECF", "<ECF><Encabezado/></ECF>", "131123456").is_err(), "sin RNC no se firma");
        assert!(rnc_del_documento_es("SemillaModel", "<SemillaModel><valor>x</valor></SemillaModel>", "131123456").is_ok());
    }

    #[test]
    fn rnc_de_9_u_11_digitos() {
        assert_eq!(rnc_valido("131-12345-6").unwrap(), "131123456");
        assert_eq!(rnc_valido("00112345678").unwrap(), "00112345678");
        assert!(rnc_valido("").is_err());
        assert!(rnc_valido("1234567890").is_err());
        assert!(rnc_valido("13112345X").is_err());
        assert!(rnc_valido("131/12345/6").is_err());
    }

    fn zip_con(archivos: &[(&str, &[u8])]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (n, b) in archivos {
            w.start_file(*n, zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut w, b).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    #[test]
    fn saca_el_p12_de_un_zip() {
        let z = zip_con(&[("__MACOSX/x.p12", b"no"), ("leeme.txt", b"hola"), ("Certificado/identity.P12", b"p12-falso")]);
        assert_eq!(desempacar(z).unwrap(), vec![b"p12-falso".to_vec()]);
        assert_eq!(desempacar(b"0\x82datos".to_vec()).unwrap(), vec![b"0\x82datos".to_vec()], "un .p12 normal pasa igual");
        let e = desempacar(zip_con(&[("cert.cer", b"x")])).unwrap_err();
        assert!(e.contains("no la llave privada"), "{e}");
        assert!(desempacar(zip_con(&[("leeme.txt", b"x")])).unwrap_err().contains("no trae ningún certificado"));
        // 21-dic-2026: archivos que no son certificados se nombran
        let xlsx = zip_con(&[("[Content_Types].xml", b"<?xml"), ("xl/workbook.xml", b"<?xml")]);
        assert!(desempacar(xlsx).unwrap_err().contains("documento de Excel"));
        assert!(desempacar(zip_con(&[("word/document.xml", b"<?xml")])).unwrap_err().contains("documento de Word"));
        assert!(desempacar(b"%PDF-1.7".to_vec()).unwrap_err().contains("un PDF"));
        assert!(desempacar(b"-----BEGIN CERTIFICATE-----".to_vec()).unwrap_err().contains("PEM"));
        assert!(desempacar(vec![0xD0, 0xCF, 0x11, 0xE0, 1]).unwrap_err().contains("Office antiguo"));
        assert!(desempacar(b"hola".to_vec()).unwrap_err().contains("otro tipo de archivo"));
        assert!(desempacar(vec![]).unwrap_err().contains("vacío"));
    }

    #[test]
    fn certificado_compartido_no_se_borra() {
        let g = json!({ "certs": { "131123456": { "huella": "A" }, "101000001": { "huella": "A" }, "130000002": { "huella": "B" } } });
        assert!(huella_en_uso(&g, "A", "131123456"), "otra empresa usa A");
        assert!(!huella_en_uso(&g, "B", "130000002"), "B solo es de una empresa");
    }
}
