// Firma e-CF con el certificado guardado en ESTA computadora (F2, decisiones del 20-dic-2026):
// - El P12 entra al almacén del sistema (Windows: Personal del usuario; Mac: llavero de inicio de sesión) como NO
//   exportable. La app solo recuerda su huella en certificado.json. Nunca se guarda ni se envía el P12 ni su contraseña.
// - Cargar y quitar el certificado: SOLO desde la ventana local «certificado» (ui/certificado.html). El panel (servidor)
//   no puede: esos comandos no están en su capacidad (escritorio-helper.php) y además aquí se revisa la ventana.
// - Firmar: el panel sí puede pedirlo, pero solo documentos de la DGII (raíces de RAICES). Cada firma queda en
//   firmas.log (fecha, raíz, e-NCF, huella SHA-256 del resultado y página que la pidió). El PIN llega en otra fase.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::PathBuf};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

const RAICES: &[&str] = &["ECF", "SemillaModel", "ARECF", "ACECF", "ANECF", "RFCE"];
const VENTANA: &str = "certificado";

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

fn huella_guardada(app: &AppHandle) -> Option<String> {
    leer_guardado(app).get("huella").and_then(|v| v.as_str()).filter(|h| h.len() == 40).map(String::from)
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

#[tauri::command]
pub async fn abrir_certificado(app: AppHandle) -> Result<(), String> {
    if let Some(w) = app.get_webview_window(VENTANA) {
        let _ = w.unminimize();
        let _ = w.set_focus();
        return Ok(());
    }
    WebviewWindowBuilder::new(&app, VENTANA, WebviewUrl::App("certificado.html".into()))
        .title("Certificado digital en esta computadora")
        .inner_size(520.0, 600.0)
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

/// Lo que el panel y la pantalla pueden saber: si hay certificado y sus datos públicos. Nunca la llave.
#[tauri::command]
pub fn cert_estado(app: AppHandle) -> Value {
    let Some(huella) = huella_guardada(&app) else {
        return json!({ "tiene": false });
    };
    match abrir(&huella) {
        Ok(l) => {
            use firma_ecf::Firmante;
            let mut d = datos_publicos(&l.certificado_b64());
            d["tiene"] = json!(true);
            d["huella"] = json!(huella);
            d["exportable"] = json!(l.es_exportable());
            d["pin"] = crate::pin::pin_estado(app.clone());
            d
        }
        Err(e) => json!({ "tiene": false, "error": format!("El certificado guardado ya no está en el sistema: {e}") }),
    }
}

#[tauri::command]
pub fn cert_importar(app: AppHandle, window: tauri::WebviewWindow, p12_b64: String, clave: String, pin: String) -> Result<Value, String> {
    exigir_ventana_local(&window)?;
    // El PIN es obligatorio y se revisa antes de tocar el almacén (decisión 20-dic-2026).
    let registro_pin = crate::pin::nuevo_registro(&pin)?;
    let p12 = B64.decode(p12_b64.trim()).map_err(|_| "El archivo no se pudo leer".to_string())?;
    let nueva = importar(&p12, &clave)?;
    if nueva.es_exportable() {
        let _ = borrar(nueva);
        return Err("El sistema dejó la llave exportable; no se guardó. Avísale a soporte.".into());
    }
    // Si había otro certificado, se quita del sistema (la app usa uno solo).
    let huella = nueva.huella();
    if let Some(vieja) = huella_guardada(&app).filter(|h| *h != huella) {
        if let Ok(l) = abrir(&vieja) {
            let _ = borrar(l);
        }
    }
    escribir_guardado(&app, &json!({ "huella": huella, "pin": registro_pin }))?;
    // Quien acaba de cargar el certificado con su contraseña y su PIN queda autorizado por 1 hora.
    crate::pin::autorizar_ahora();
    Ok(cert_estado(app))
}

#[tauri::command]
pub fn cert_borrar(app: AppHandle, window: tauri::WebviewWindow) -> Result<Value, String> {
    exigir_ventana_local(&window)?;
    if let Some(h) = huella_guardada(&app) {
        if let Ok(l) = abrir(&h) {
            borrar(l)?;
        }
    }
    let _ = fs::remove_file(carpeta(&app)?.join("certificado.json"));
    Ok(json!({ "tiene": false }))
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
        let huella = huella_guardada(&app).ok_or("No hay certificado en esta computadora.")?;
        crate::pin::asegurar_autorizado(&app)?;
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
pub(crate) fn exigir_firmado_aqui(app: &AppHandle, xml: &str) -> Result<(), String> {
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
    let huella = huella_guardada(app).ok_or("No hay certificado en esta computadora.")?;
    let propio = abrir(&huella)?.certificado_b64();
    if cert_doc.is_empty() || cert_doc != propio {
        return Err("Ese documento no está firmado con el certificado de esta computadora: no se envía.".into());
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
pub async fn firmar_ecf(app: AppHandle, webview: tauri::Webview, xml: String, fecha_hora_firma: Option<String>) -> Result<Value, String> {
    let origen = webview.url().map(|u| u.origin().ascii_serialization()).unwrap_or_default();
    let r = tauri::async_runtime::spawn_blocking(move || firmar_interno(&app, &xml, fecha_hora_firma, &origen))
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
pub(crate) fn firmar_interno(app: &AppHandle, xml: &str, fecha_hora_firma: Option<String>, origen: &str) -> Result<Firmado, String> {
    let raiz = raiz_de(xml)?;
    if !RAICES.contains(&raiz.as_str()) {
        anotar(app, json!({ "fecha": ahora(), "rechazado": raiz, "origen": origen }));
        return Err(format!("La app solo firma documentos de la DGII (e-CF, semilla y acuses), no «{raiz}»."));
    }
    let huella = huella_guardada(app).ok_or("No hay certificado en esta computadora. Cárgalo desde la pantalla «Certificado».")?;
    crate::pin::asegurar_autorizado(app)?;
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
            "sha256": Sha256::digest(r.xml.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "origen": origen,
        }),
    );
    Ok(Firmado { xml: r.xml, raiz, signature_value: r.signature_value, codigo_seguridad: r.codigo_seguridad, fecha_hora_firma: fh })
}

/// «dd-mm-aaaa hh:mm:ss» en la hora local de esta computadora (formato de FechaHoraFirma).
fn ahora() -> String {
    chrono::Local::now().format("%d-%m-%Y %H:%M:%S").to_string()
}
