// PIN de la app para firmar (F3-04, decisiones del 20-dic-2026):
// - Obligatorio: se crea al cargar el certificado (6 dígitos o más). Se guarda solo su huella PBKDF2-SHA256 con sal.
// - Se escribe SOLO en la ventana local «pin» (ui/pin.html), nunca en el panel: así el servidor no puede verlo ni repetirlo.
// - Una vez correcto, autoriza firmar el tiempo que escogió el DUEÑO del certificado (en memoria: cerrar la app la borra).
// 22-dic-2026 (carta INDOTEL DE-0004008-26, art. 7.2 c de la Res. 067-2025, control exclusivo del firmante):
//   * Las reglas de firma automática las define y cambia SOLO el dueño, en la ventana local «Certificado» y con su PIN
//     (reglas_firma_guardar). El panel no puede leerlas para cambiarlas ni pedir firmas fuera de ellas.
//   * Ese tiempo vale para lo que pide el panel (servidor). Lo que se hace en las ventanas locales de la app (venta sin
//     conexión, archivo del portal) sigue con 1 hora (LOCAL).
// 1-ene-2027 (Erick: «si ya lo puse automático no tiene sentido pedirlo en cada venta»):
//   * La semilla (entrar a la DGII) sigue la regla del dueño: con 1 hora fija, el PIN volvía a salir aunque la regla fuera 12 h.
//   * Regla «Siempre»: queda guardada, no vence y sigue al cerrar la app, hasta que el dueño la cambie o toque «Bloquear
//     ahora» (queda en pausa hasta el próximo PIN). Las copias para vender sin internet están cifradas con el PIN: al abrir
//     la app, esa venta lo pide una vez.
//   * Guardar la regla (pide el PIN) ya deja autorizado: no se pide otra vez en la primera venta.
//   * Las anulaciones (ANECF) piden el PIN siempre (pedir_pin). 27-dic-2026 (Erick): la aprobación comercial (ACECF) ya no;
//     sigue la regla de firma automática del dueño, como los e-CF.
// - 5 fallos seguidos bloquean 15 minutos (queda guardado: cerrar la app no lo salta).
// - Olvido: volver a cargar el certificado con la contraseña del P12 y elegir un PIN nuevo.
use crate::firma;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use sha2::Sha256;
use std::sync::mpsc::{channel, Sender};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};

const VENTANA: &str = "pin";
const ITERACIONES: u32 = 210_000;
/// Opciones de firma automática que puede escoger el dueño (minutos; 0 = pedir el PIN cada vez). Sin escoger: 60.
pub(crate) const OPCIONES_MIN: &[(u64, &str)] = &[
    (0, "Pedir el PIN cada vez"),
    (15, "15 minutos"),
    (60, "1 hora"),
    (240, "4 horas"),
    (720, "Todo el día (12 horas)"),
    (SIEMPRE, "Siempre (hasta que yo lo cambie)"),
];
/// Minutos que representan «Siempre» (10 años): un número, para que el panel siga leyendo autorizado_min > 0.
pub(crate) const SIEMPRE: u64 = 5_256_000;
const REGLA_INICIAL: u64 = 60;
const LOCAL: Duration = Duration::from_secs(60 * 60);
const MAX_FALLOS: u64 = 5;
const BLOQUEO_SEG: u64 = 15 * 60;
const ESPERA_PIN: Duration = Duration::from_secs(120);

static AUTORIZADO_HASTA: Mutex<Option<Instant>> = Mutex::new(None); // lo que pide el panel (regla del dueño)
static LOCAL_HASTA: Mutex<Option<Instant>> = Mutex::new(None); // ventanas locales de la app y la semilla
static MOTIVO: Mutex<String> = Mutex::new(String::new()); // qué se va a firmar (lo muestra la ventana del PIN)
static ESPERANDO: Mutex<Vec<Sender<bool>>> = Mutex::new(Vec::new());

fn ahora_seg() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub(crate) fn pin_valido(pin: &str) -> Result<(), String> {
    if pin.len() < 6 || !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err("El PIN debe tener 6 dígitos o más, solo números.".into());
    }
    if pin.chars().all(|c| c == pin.chars().next().unwrap()) || "0123456789012345".contains(pin) || "9876543210987654".contains(pin) {
        return Err("Ese PIN es muy fácil de adivinar (números repetidos o seguidos). Elige otro.".into());
    }
    Ok(())
}

fn derivar(pin: &str, sal: &[u8], iter: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(pin.as_bytes(), sal, iter, &mut out);
    out
}

/// Datos que se guardan en certificado.json para un PIN nuevo (nunca el PIN).
pub(crate) fn nuevo_registro(pin: &str) -> Result<Value, String> {
    pin_valido(pin)?;
    let mut sal = [0u8; 16];
    getrandom::getrandom(&mut sal).map_err(|e| e.to_string())?;
    let h = derivar(pin, &sal, ITERACIONES);
    Ok(json!({ "sal": B64.encode(sal), "hash": B64.encode(h), "iter": ITERACIONES, "fallos": 0, "bloqueado_hasta": 0 }))
}

fn iguales(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Minutos de firma automática que escogió el dueño (guardado en certificado.json → reglas).
pub(crate) fn regla_min(app: &AppHandle) -> u64 {
    let v = firma::leer_guardado(app).pointer("/reglas/autoriza_min").and_then(|v| v.as_u64()).unwrap_or(REGLA_INICIAL);
    if OPCIONES_MIN.iter().any(|(m, _)| *m == v) { v } else { REGLA_INICIAL }
}

/// ¿Está encendida la regla «Siempre»? (guardada con el PIN del dueño y sin pausa)
fn siempre_activa(g: &Value) -> bool {
    g.get("pin").is_some_and(|p| !p.is_null())
        && g.pointer("/reglas/autoriza_min").and_then(|v| v.as_u64()) == Some(SIEMPRE)
        && g.pointer("/reglas/pausada").and_then(|v| v.as_bool()) != Some(true)
}

/// Pausa o reanuda la regla «Siempre» (con otra regla, o sin PIN, no toca nada).
fn pausar_siempre(app: &AppHandle, pausa: bool) {
    let mut g = firma::leer_guardado(app);
    if g.get("pin").is_none() || g.pointer("/reglas/autoriza_min").and_then(|v| v.as_u64()) != Some(SIEMPRE) || siempre_activa(&g) != pausa {
        return;
    }
    g["reglas"]["pausada"] = json!(pausa);
    if let Err(e) = firma::escribir_guardado(app, &g) {
        eprintln!("regla de firma: {e}");
    }
}

pub(crate) fn autorizar_ahora(app: &AppHandle) {
    pausar_siempre(app, false);
    let regla = regla_min(app);
    if let Ok(mut g) = AUTORIZADO_HASTA.lock() {
        *g = if regla == 0 || regla == SIEMPRE { None } else { Some(Instant::now() + Duration::from_secs(regla * 60)) };
    }
    if let Ok(mut g) = LOCAL_HASTA.lock() {
        *g = Some(Instant::now() + LOCAL);
    }
}

fn minutos(m: &Mutex<Option<Instant>>) -> u64 {
    m.lock()
        .ok()
        .and_then(|g| *g)
        .and_then(|h| h.checked_duration_since(Instant::now()))
        .map(|d| d.as_secs().div_ceil(60))
        .unwrap_or(0)
}

/// Minutos que le quedan a la firma automática de lo que pide el panel.
pub(crate) fn minutos_autorizado(app: &AppHandle) -> u64 {
    if siempre_activa(&firma::leer_guardado(app)) {
        return SIEMPRE;
    }
    minutos(&AUTORIZADO_HASTA)
}

/// Minutos que le quedan a la autorización de las ventanas locales (venta sin conexión, portal).
pub(crate) fn minutos_local(app: &AppHandle) -> u64 {
    if siempre_activa(&firma::leer_guardado(app)) {
        return SIEMPRE;
    }
    minutos(&LOCAL_HASTA)
}

fn avisar_esperando(ok: bool) {
    if let Ok(mut v) = ESPERANDO.lock() {
        for s in v.drain(..) {
            let _ = s.send(ok);
        }
    }
}

/// Llamar desde un hilo que puede esperar (no el principal). Lo que pide el panel: si la regla del dueño no tiene tiempo
/// vigente, abre la ventana del PIN y espera hasta 2 minutos a que la persona lo escriba.
pub(crate) fn asegurar_autorizado(app: &AppHandle, motivo: &str) -> Result<(), String> {
    if minutos_autorizado(app) > 0 {
        return Ok(());
    }
    pedir_pin(app, motivo)
}

/// La semilla de la DGII: vale la regla del dueño o la hora de las ventanas locales, lo que dure más.
pub(crate) fn asegurar_semilla(app: &AppHandle) -> Result<(), String> {
    if minutos_autorizado(app) > 0 || minutos_local(app) > 0 {
        return Ok(());
    }
    pedir_pin(app, "Entrar a la DGII")
}

/// Ventanas locales de la app (venta sin conexión, archivo del portal).
pub(crate) fn asegurar_local(app: &AppHandle, motivo: &str) -> Result<(), String> {
    if minutos_local(app) > 0 {
        return Ok(());
    }
    pedir_pin(app, motivo)
}

/// Pide el PIN aunque haya autorización vigente (anulaciones y aprobaciones comerciales, o la regla «cada vez»).
pub(crate) fn pedir_pin(app: &AppHandle, motivo: &str) -> Result<(), String> {
    if let Ok(mut m) = MOTIVO.lock() {
        *m = motivo.to_string();
    }
    let guardado = firma::leer_guardado(app);
    if guardado.get("pin").is_none() {
        return Err("La app no tiene PIN. Carga un certificado en «Certificado» para crear uno.".into());
    }
    let (tx, rx) = channel();
    ESPERANDO.lock().map_err(|_| "Error interno de la app".to_string())?.push(tx);
    let h = app.clone();
    let _ = app.run_on_main_thread(move || abrir_ventana(&h));
    match rx.recv_timeout(ESPERA_PIN) {
        Ok(true) => Ok(()),
        Ok(false) => Err("No se autorizó la firma: se cerró la ventana del PIN.".into()),
        Err(_) => Err("No se escribió el PIN a tiempo. Vuelve a intentarlo.".into()),
    }
}

fn abrir_ventana(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(VENTANA) {
        let _ = w.unminimize();
        let _ = w.set_focus();
        return;
    }
    if let Ok(w) = WebviewWindowBuilder::new(app, VENTANA, WebviewUrl::App("pin.html".into()))
        .title("PIN para firmar")
        .inner_size(380.0, 480.0)
        .resizable(false)
        .always_on_top(true)
        .center()
        .build()
    {
        let _ = w.set_focus();
        w.on_window_event(|e| {
            if let tauri::WindowEvent::Destroyed = e {
                avisar_esperando(false);
            }
        });
    }
}

fn exigir_ventana_pin(w: &tauri::WebviewWindow) -> Result<(), String> {
    let url = w.url().map_err(|e| e.to_string())?;
    let local = url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost");
    if w.label() != VENTANA || !local {
        return Err("El PIN solo se escribe en la ventana de la app.".into());
    }
    Ok(())
}

#[tauri::command]
pub fn pin_estado(app: AppHandle) -> Value {
    let g = firma::leer_guardado(&app);
    let p = g.get("pin").cloned().unwrap_or(Value::Null);
    let bloqueado = p.get("bloqueado_hasta").and_then(|v| v.as_u64()).unwrap_or(0).saturating_sub(ahora_seg());
    json!({
        "tiene_pin": !p.is_null(),
        "autorizado_min": minutos_autorizado(&app),
        "siempre": siempre_activa(&g),
        "siempre_min": SIEMPRE,
        "bloqueado_seg": bloqueado,
        "regla_min": regla_min(&app),
        "motivo": MOTIVO.lock().map(|m| m.clone()).unwrap_or_default(),
        "fallos": p.get("fallos").and_then(|v| v.as_u64()).unwrap_or(0),
    })
}

#[tauri::command]
pub fn pin_verificar(app: AppHandle, window: tauri::WebviewWindow, pin: String) -> Result<Value, String> {
    exigir_ventana_pin(&window)?;
    verificar(&app, &pin)?;
    autorizar_ahora(&app);
    if let Ok(mut m) = MOTIVO.lock() {
        m.clear();
    }
    crate::offline::al_verificar_pin(&app, &pin); // F9-02: abre la copia local para vender sin conexión
    avisar_esperando(true);
    let _ = window.close();
    Ok(json!({ "ok": true, "autorizado_min": minutos_autorizado(&app) }))
}

/// Revisa el PIN de la app con sus intentos y bloqueo (ventana del PIN y al agregar otro certificado). No autoriza.
pub(crate) fn verificar(app: &AppHandle, pin: &str) -> Result<(), String> {
    let mut g = firma::leer_guardado(app);
    let Some(p) = g.get_mut("pin") else {
        return Err("La app no tiene PIN. Carga un certificado en «Certificado».".into());
    };
    let ahora = ahora_seg();
    let bloq = p.get("bloqueado_hasta").and_then(|v| v.as_u64()).unwrap_or(0);
    if bloq > ahora {
        return Err(format!("Demasiados intentos. Espera {} min.", (bloq - ahora).div_ceil(60)));
    }
    let sal = B64.decode(p.get("sal").and_then(|v| v.as_str()).unwrap_or("")).unwrap_or_default();
    let hash = B64.decode(p.get("hash").and_then(|v| v.as_str()).unwrap_or("")).unwrap_or_default();
    let iter = p.get("iter").and_then(|v| v.as_u64()).unwrap_or(ITERACIONES as u64) as u32;
    if iguales(&derivar(pin, &sal, iter), &hash) {
        p["fallos"] = json!(0);
        p["bloqueado_hasta"] = json!(0);
        firma::escribir_guardado(app, &g)?;
        return Ok(());
    }
    let fallos = p.get("fallos").and_then(|v| v.as_u64()).unwrap_or(0) + 1;
    p["fallos"] = json!(if fallos >= MAX_FALLOS { 0 } else { fallos });
    if fallos >= MAX_FALLOS {
        p["bloqueado_hasta"] = json!(ahora + BLOQUEO_SEG);
    }
    firma::escribir_guardado(app, &g)?;
    if fallos >= MAX_FALLOS {
        Err(format!("PIN incorrecto. Se bloqueó la firma por {} minutos.", BLOQUEO_SEG / 60))
    } else {
        Err(format!("PIN incorrecto. Te quedan {} intentos.", MAX_FALLOS - fallos))
    }
}

/// Quita la autorización ya (botón «Bloquear ahora»). Lo puede pedir el panel: solo resta permisos.
#[tauri::command]
pub fn pin_bloquear(app: AppHandle) {
    pausar_siempre(&app, true);
    if let Ok(mut g) = AUTORIZADO_HASTA.lock() {
        *g = None;
    }
    if let Ok(mut g) = LOCAL_HASTA.lock() {
        *g = None;
    }
    crate::offline::cerrar_todas();
}

#[tauri::command]
pub fn cerrar_pin(app: AppHandle) {
    if let Some(w) = app.get_webview_window(VENTANA) {
        let _ = w.close();
    }
}

/// Reglas de firma automática, para la ventana local «Certificado».
#[tauri::command]
pub fn reglas_firma(app: AppHandle, window: tauri::WebviewWindow) -> Result<Value, String> {
    firma::exigir_ventana_local_pub(&window)?;
    Ok(json!({
        "regla_min": regla_min(&app),
        "opciones": OPCIONES_MIN.iter().map(|(m, t)| json!({ "min": m, "texto": t })).collect::<Vec<_>>(),
        "siempre_pin": ["Anulaciones de e-NCF (ANECF)"],
    }))
}

/// Cambia la regla de firma automática. Solo el dueño: ventana local «Certificado» y su PIN.
#[tauri::command]
pub fn reglas_firma_guardar(app: AppHandle, window: tauri::WebviewWindow, regla_min: u64, pin: String) -> Result<Value, String> {
    firma::exigir_ventana_local_pub(&window)?;
    if !OPCIONES_MIN.iter().any(|(m, _)| *m == regla_min) {
        return Err("Esa opción no existe.".into());
    }
    verificar(&app, &pin)?;
    let mut g = firma::leer_guardado(&app);
    g["reglas"] = json!({ "autoriza_min": regla_min, "cambiada": ahora_seg() });
    firma::escribir_guardado(&app, &g)?;
    // Acaba de escribir su PIN: queda autorizado desde ya con la regla nueva (con «cada vez», nada queda autorizado)
    autorizar_ahora(&app);
    crate::offline::al_verificar_pin(&app, &pin);
    firma::anotar_regla(&app, regla_min);
    reglas_firma(app, window)
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn las_opciones_de_firma_automatica_incluyen_cada_vez_y_la_inicial() {
        assert!(OPCIONES_MIN.iter().any(|(m, _)| *m == 0));
        assert!(OPCIONES_MIN.iter().any(|(m, _)| *m == REGLA_INICIAL));
    }

    #[test]
    fn siempre_queda_guardada_y_solo_vale_con_pin_y_sin_pausa() {
        assert!(OPCIONES_MIN.iter().any(|(m, _)| *m == SIEMPRE));
        let g = json!({ "pin": { "hash": "x" }, "reglas": { "autoriza_min": SIEMPRE } });
        assert!(siempre_activa(&g));
        let leida: Value = serde_json::from_str(&g.to_string()).unwrap();
        assert!(siempre_activa(&leida), "sigue igual al volver a abrir la app");
        assert!(!siempre_activa(&json!({ "pin": { "hash": "x" }, "reglas": { "autoriza_min": SIEMPRE, "pausada": true } })));
        assert!(!siempre_activa(&json!({ "pin": { "hash": "x" }, "reglas": { "autoriza_min": 720 } })));
        assert!(!siempre_activa(&json!({ "reglas": { "autoriza_min": SIEMPRE } })), "sin PIN no");
        assert!(!siempre_activa(&Value::Null));
    }

    #[test]
    fn pin_debe_ser_de_6_digitos_y_no_obvio() {
        assert!(pin_valido("482915").is_ok());
        assert!(pin_valido("12345").is_err());
        assert!(pin_valido("12ab56").is_err());
        assert!(pin_valido("111111").is_err());
        assert!(pin_valido("123456").is_err());
        assert!(pin_valido("654321").is_err());
    }

    #[test]
    fn el_registro_no_guarda_el_pin_y_lo_reconoce() {
        let r = nuevo_registro("482915").unwrap();
        assert!(!r.to_string().contains("482915"));
        let sal = B64.decode(r["sal"].as_str().unwrap()).unwrap();
        let hash = B64.decode(r["hash"].as_str().unwrap()).unwrap();
        assert!(iguales(&derivar("482915", &sal, ITERACIONES), &hash));
        assert!(!iguales(&derivar("482916", &sal, ITERACIONES), &hash));
    }
}
