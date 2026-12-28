// Autenticación con la DGII desde ESTA computadora (F4-01, decisiones del 20-dic-2026):
// - La app pide la semilla, la firma con el certificado del almacén del sistema y recibe el token. El token se queda en la
//   memoria de la app (no se escribe en disco ni se le entrega al panel): el panel solo sabe si hay uno vigente.
// - Destinos fijos: solo https://ecf.dgii.gov.do y https://fc.dgii.gov.do. El panel elige el ambiente, no la dirección.
// - Mismo formato que el servidor (ecf-dgii-helper.php): GET semilla; POST multipart, campo «xml», archivo «semilla.xml».
// - Un token por empresa y ambiente (20-dic-2026): cada pedido trae el RNC de la empresa (`empresa`) y usa su certificado.
use crate::firma;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tauri::AppHandle;

struct Token {
    valor: String,
    vence: Instant,
    expira_dgii: String,
}

static TOKENS: Mutex<Option<HashMap<String, Token>>> = Mutex::new(None);

/// Ruta de cada ambiente en ecf.dgii.gov.do (igual que ecf_dgii_ambientes() del servidor).
fn ruta(ambiente: &str) -> Result<&'static str, String> {
    match ambiente {
        "precert" => Ok("testecf"),
        "certificacion" => Ok("certecf"),
        "produccion" => Ok("ecf"),
        _ => Err(format!("Ambiente de la DGII desconocido: «{ambiente}»")),
    }
}

/// Única forma de armar una dirección de la DGII: host fijo + ambiente + servicio conocido.
pub(crate) fn url(ambiente: &str, servicio: &str) -> Result<String, String> {
    let r = ruta(ambiente)?;
    let (host, camino) = match servicio {
        "semilla" => ("ecf.dgii.gov.do", "autenticacion/api/autenticacion/semilla"),
        "validar_semilla" => ("ecf.dgii.gov.do", "autenticacion/api/autenticacion/validarsemilla"),
        // F4-02 (20-dic-2026): envíos y consulta, mismas rutas que ecf_dgii_urls() del servidor
        "recepcion" => ("ecf.dgii.gov.do", "recepcion/api/facturaselectronicas"),
        "recepcion_fc" => ("fc.dgii.gov.do", "recepcionfc/api/recepcion/ecf"),
        "aprobacion_comercial" => ("ecf.dgii.gov.do", "aprobacioncomercial/api/aprobacioncomercial"),
        "anulacion" => ("ecf.dgii.gov.do", "anulacionrangos/api/operaciones/anularrango"),
        "consulta_resultado" => ("ecf.dgii.gov.do", "consultaresultado/api/consultas/estado"),
        "directorio" => ("ecf.dgii.gov.do", "consultadirectorio/api/consultas/obtenerdirectorioporrnc"),
        // 27-dic-2026: ¿la DGII recibió este e-NCF? (antes de liberar números que una PC no usó)
        "consulta_trackids" => ("ecf.dgii.gov.do", "consultatrackids/api/trackids/consulta"),
        _ => return Err(format!("Servicio de la DGII no permitido: «{servicio}»")),
    };
    Ok(format!("https://{host}/{r}/{camino}"))
}

fn agente() -> ureq::Agent {
    ureq::AgentBuilder::new().timeout(Duration::from_secs(25)).build()
}

fn multipart_xml(campo: &str, archivo: &str, xml: &str) -> (String, Vec<u8>) {
    let limite = format!("----asistorapp{:x}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0));
    let mut cuerpo = Vec::new();
    cuerpo.extend_from_slice(
        format!("--{limite}\r\nContent-Disposition: form-data; name=\"{campo}\"; filename=\"{archivo}\"\r\nContent-Type: text/xml\r\n\r\n").as_bytes(),
    );
    cuerpo.extend_from_slice(xml.as_bytes());
    cuerpo.extend_from_slice(format!("\r\n--{limite}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={limite}"), cuerpo)
}

fn token_de_respuesta(texto: &str) -> (String, String, String) {
    if let Ok(j) = serde_json::from_str::<Value>(texto) {
        let t = j.get("token").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let e = j.get("expira").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let m = j.get("mensaje").or_else(|| j.get("message")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        return (t, e, m);
    }
    let t = texto
        .split("<token>")
        .nth(1)
        .and_then(|r| r.split("</token>").next())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    (t, String::new(), String::new())
}

/// Pide un token nuevo a la DGII con el certificado de esta computadora.
#[tauri::command]
pub async fn dgii_autenticar(app: AppHandle, webview: tauri::Webview, empresa: String, ambiente: String) -> Result<Value, String> {
    let origen = webview.url().map(|u| u.origin().ascii_serialization()).unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || autenticar(&app, &empresa, &ambiente, &origen)).await.map_err(|e| e.to_string())?
}

/// Clave del token: empresa (solo dígitos) y ambiente.
fn clave_token(empresa: &str, ambiente: &str) -> String {
    format!("{}:{ambiente}", firma::rnc_valido(empresa).unwrap_or_default())
}

fn autenticar(app: &AppHandle, empresa: &str, ambiente: &str, origen: &str) -> Result<Value, String> {
    firma::rnc_valido(empresa)?;
    let ag = agente();
    let semilla = ag
        .get(&url(ambiente, "semilla")?)
        .set("Accept", "*/*")
        .call()
        .map_err(|e| format!("No se pudo obtener la semilla de la DGII: {e}"))?
        .into_string()
        .map_err(|e| e.to_string())?;
    let firmada = firma::firmar_interno(app, empresa, &semilla, None, origen)?;
    if firmada.raiz != "SemillaModel" {
        return Err(format!("La DGII no devolvió una semilla (llegó «{}»).", firmada.raiz));
    }
    let (tipo, cuerpo) = multipart_xml("xml", "semilla.xml", &firmada.xml);
    let resp = ag
        .post(&url(ambiente, "validar_semilla")?)
        .set("Accept", "application/json")
        .set("Content-Type", &tipo)
        .send_bytes(&cuerpo);
    let (codigo, texto) = match resp {
        Ok(r) => (r.status(), r.into_string().unwrap_or_default()),
        Err(ureq::Error::Status(c, r)) => (c, r.into_string().unwrap_or_default()),
        Err(e) => return Err(format!("No se pudo hablar con la DGII: {e}")),
    };
    let (token, expira, mensaje) = token_de_respuesta(&texto);
    if !(200..300).contains(&codigo) || token.is_empty() {
        return Err(format!("La DGII no entregó token{}", if mensaje.is_empty() { format!(" (HTTP {codigo})") } else { format!(": {mensaje}") }));
    }
    let mut g = TOKENS.lock().map_err(|_| "Error interno de la app".to_string())?;
    g.get_or_insert_with(HashMap::new).insert(
        clave_token(empresa, ambiente),
        // La DGII da 1 hora; se renueva 5 minutos antes, igual que el servidor.
        Token { valor: token, vence: Instant::now() + Duration::from_secs(55 * 60), expira_dgii: expira.clone() },
    );
    Ok(json!({ "ok": true, "ambiente": ambiente, "expira": expira }))
}

/// Token vigente o uno nuevo (pide la semilla; puede pedir el PIN). Solo en un hilo que puede esperar.
fn token_o_nuevo(app: &AppHandle, empresa: &str, ambiente: &str, origen: &str, forzar: bool) -> Result<String, String> {
    if !forzar {
        if let Some(t) = token_vigente(empresa, ambiente) {
            return Ok(t);
        }
    }
    autenticar(app, empresa, ambiente, origen)?;
    token_vigente(empresa, ambiente).ok_or_else(|| "La DGII no entregó token".to_string())
}

/// Respuesta de la DGII tal cual (el servidor la interpreta con la misma lógica de siempre).
fn respuesta(r: Result<ureq::Response, ureq::Error>) -> Result<(u16, String), String> {
    match r {
        Ok(x) => Ok((x.status(), x.into_string().unwrap_or_default())),
        Err(ureq::Error::Status(c, x)) => Ok((c, x.into_string().unwrap_or_default())),
        Err(e) => Err(format!("No se pudo hablar con la DGII: {e}")),
    }
}

fn nombre_archivo_valido(a: &str) -> bool {
    a.len() <= 60 && a.ends_with(".xml") && a.trim_end_matches(".xml").chars().all(|c| c.is_ascii_alphanumeric())
}

/// Envía a la DGII un documento YA FIRMADO con el certificado de esta computadora (decisión 20-dic-2026: el token de la
/// PC no sirve para mandar documentos firmados por otro). Devuelve el código HTTP y el cuerpo de la respuesta.
#[tauri::command]
pub async fn dgii_enviar(app: AppHandle, webview: tauri::Webview, empresa: String, ambiente: String, servicio: String, xml: String, archivo: String) -> Result<Value, String> {
    let origen = webview.url().map(|u| u.origin().ascii_serialization()).unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || {
        if !matches!(servicio.as_str(), "recepcion" | "recepcion_fc" | "aprobacion_comercial" | "anulacion") {
            return Err(format!("Envío no permitido: «{servicio}»"));
        }
        if !nombre_archivo_valido(&archivo) {
            return Err("Nombre de archivo no válido".into());
        }
        firma::exigir_firmado_aqui(&app, &empresa, &xml)?;
        let destino = url(&ambiente, &servicio)?;
        let (tipo, cuerpo) = multipart_xml("xml", &archivo, &xml);
        let mut ultimo = (0u16, String::new());
        for intento in 0..2 {
            let token = token_o_nuevo(&app, &empresa, &ambiente, &origen, intento > 0)?;
            ultimo = respuesta(
                agente()
                    .post(&destino)
                    .set("Accept", "application/json")
                    .set("Authorization", &format!("Bearer {token}"))
                    .set("Content-Type", &tipo)
                    .send_bytes(&cuerpo),
            )?;
            if ultimo.0 != 401 {
                break;
            }
        }
        firma::anotar_envio(&app, &servicio, &archivo, ultimo.0, &origen);
        Ok(json!({ "http": ultimo.0, "cuerpo": ultimo.1 }))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// GET a la DGII con el token de esta computadora (renueva el token una vez si responde 401).
fn get_con_token(app: &AppHandle, empresa: &str, ambiente: &str, origen: &str, destino: &str) -> Result<(u16, String), String> {
    let mut ultimo = (0u16, String::new());
    for intento in 0..2 {
        let token = token_o_nuevo(app, empresa, ambiente, origen, intento > 0)?;
        ultimo = respuesta(agente().get(destino).set("Accept", "application/json").set("Authorization", &format!("Bearer {token}")).call())?;
        if ultimo.0 != 401 {
            break;
        }
    }
    Ok(ultimo)
}

/// Directorio de receptores electrónicos de la DGII para un RNC (para entregar el e-CF al comprador; quien habla con el
/// comprador es el servidor: decisión del 20-dic-2026).
#[tauri::command]
pub async fn dgii_directorio(app: AppHandle, webview: tauri::Webview, empresa: String, ambiente: String, rnc: String) -> Result<Value, String> {
    let origen = webview.url().map(|u| u.origin().ascii_serialization()).unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || {
        if !matches!(rnc.len(), 9 | 11) || !rnc.chars().all(|c| c.is_ascii_digit()) {
            return Err("RNC no válido".into());
        }
        let destino = format!("{}?RNC={}", url(&ambiente, "directorio")?, rnc);
        let (http, cuerpo) = get_con_token(&app, &empresa, &ambiente, &origen, &destino)?;
        Ok(json!({ "http": http, "cuerpo": cuerpo }))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Consulta el resultado de un TrackId con el token de esta computadora.
#[tauri::command]
pub async fn dgii_consultar(app: AppHandle, webview: tauri::Webview, empresa: String, ambiente: String, track_id: String) -> Result<Value, String> {
    let origen = webview.url().map(|u| u.origin().ascii_serialization()).unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || {
        if track_id.is_empty() || track_id.len() > 80 || !track_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err("TrackId no válido".into());
        }
        let destino = format!("{}?trackid={}", url(&ambiente, "consulta_resultado")?, track_id);
        let ultimo = get_con_token(&app, &empresa, &ambiente, &origen, &destino)?;
        Ok(json!({ "http": ultimo.0, "cuerpo": ultimo.1 }))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// e-NCF con forma válida: E + tipo (2 dígitos) + secuencia (10 dígitos).
fn encf_valido(e: &str) -> bool {
    e.len() == 13 && e.starts_with('E') && e[1..].chars().all(|c| c.is_ascii_digit())
}

/// 27-dic-2026 (pedido de Erick): antes de liberar números reservados que una PC no usó, pregunta a la DGII si recibió
/// alguno (Consulta TrackIds: RNC emisor + e-NCF). Hasta 100 por llamada; devuelve la respuesta de cada uno tal cual y el
/// servidor la interpreta (lista vacía = nunca llegó). El RNC es el de la empresa del certificado: no se consulta otro.
#[tauri::command]
pub async fn dgii_trackids(app: AppHandle, webview: tauri::Webview, empresa: String, ambiente: String, encfs: Vec<String>) -> Result<Value, String> {
    let origen = webview.url().map(|u| u.origin().ascii_serialization()).unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || {
        let rnc = firma::rnc_valido(&empresa)?;
        if encfs.is_empty() || encfs.len() > 100 || !encfs.iter().all(|e| encf_valido(e)) {
            return Err("Lista de e-NCF no válida (de 1 a 100).".into());
        }
        let base = url(&ambiente, "consulta_trackids")?;
        let mut out = Vec::with_capacity(encfs.len());
        for e in &encfs {
            let destino = format!("{base}?RncEmisor={rnc}&Encf={e}");
            let (http, cuerpo) = get_con_token(&app, &empresa, &ambiente, &origen, &destino)?;
            out.push(json!({ "encf": e, "http": http, "cuerpo": cuerpo }));
        }
        Ok(json!({ "rnc": rnc, "resultados": out }))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Si la app tiene un token vigente para ese ambiente (nunca devuelve el token).
#[tauri::command]
pub fn dgii_token_estado(empresa: String, ambiente: String) -> Value {
    let g = TOKENS.lock().ok();
    match g.as_ref().and_then(|m| m.as_ref()).and_then(|m| m.get(&clave_token(&empresa, &ambiente))) {
        Some(t) if t.vence > Instant::now() => json!({ "vigente": true, "expira": t.expira_dgii }),
        _ => json!({ "vigente": false }),
    }
}

/// Token vigente para usarlo en los envíos (F4-02). Solo dentro de la app.
pub(crate) fn token_vigente(empresa: &str, ambiente: &str) -> Option<String> {
    let g = TOKENS.lock().ok()?;
    g.as_ref()?.get(&clave_token(empresa, ambiente)).filter(|t| t.vence > Instant::now()).map(|t| t.valor.clone())
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn trackids_solo_encf_validos() {
        assert!(encf_valido("E310000000033"));
        assert!(!encf_valido("E31000000003"));
        assert!(!encf_valido("B010000000001"));
        assert!(!encf_valido("E31000000003&"));
        assert_eq!(url("produccion", "consulta_trackids").unwrap(), "https://ecf.dgii.gov.do/ecf/consultatrackids/api/trackids/consulta");
    }

    #[test]
    fn solo_direcciones_de_la_dgii() {
        assert_eq!(url("precert", "semilla").unwrap(), "https://ecf.dgii.gov.do/testecf/autenticacion/api/autenticacion/semilla");
        assert_eq!(url("produccion", "validar_semilla").unwrap(), "https://ecf.dgii.gov.do/ecf/autenticacion/api/autenticacion/validarsemilla");
        assert!(url("otro", "semilla").is_err());
        assert!(url("precert", "https://otro.sitio").is_err());
        assert_eq!(url("certificacion", "recepcion_fc").unwrap(), "https://fc.dgii.gov.do/certecf/recepcionfc/api/recepcion/ecf");
        assert!(nombre_archivo_valido("130000001E310000000001.xml"));
        assert!(!nombre_archivo_valido("../otro.xml"));
        assert!(!nombre_archivo_valido("a b.xml"));
    }

    #[test]
    fn lee_el_token_en_json_o_xml() {
        assert_eq!(token_de_respuesta(r#"{"token":"abc","expira":"2026-12-20T15:00:00"}"#).0, "abc");
        assert_eq!(token_de_respuesta("<r><token> xyz </token></r>").0, "xyz");
    }
}
