// F9-02 (21-dic-2026): copia local para vender sin internet (decisiones de Erick en Avances F9-01).
// - Una base SQLite por empresa (RNC) en la carpeta de la app: offline/<rnc>.db. Solo empresas con su certificado aquí.
// - Lo guardado va cifrado con una «caja sellada» (X25519): la app escribe la copia sin pedir el PIN (se pone al día
//   sola con conexión) y solo la lee con la llave privada, que se abre con el PIN de la app.
// - La llave privada se guarda dos veces: cifrada con el PIN (AES-256-GCM, PBKDF2 210 000 vueltas) y cifrada con una
//   «llave de rescate» que se guarda en el servidor. Si se olvida el PIN con ventas sin subir, un administrador con sesión
//   trae esa llave y la app abre lo pendiente (decisión del 21-dic-2026). La llave de rescate se queda en la PC solo
//   hasta que el servidor confirma que la guardó y ya existe la copia cifrada con el PIN.
// - La llave abierta vive en memoria mientras dure la autorización del PIN (1 hora) y se borra con «Bloquear ahora».
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use crypto_box::{PublicKey, SecretKey};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::{AppHandle, Manager};

const ITERACIONES: u32 = 210_000;
const MAX_COPIA: usize = 25 * 1024 * 1024;

/// Llaves privadas abiertas en esta sesión, por RNC (se borran al quitar la autorización del PIN).
static ABIERTAS: Mutex<Option<HashMap<String, [u8; 32]>>> = Mutex::new(None);
/// F9-08: quién está vendiendo en la ventana de venta, por RNC: (id, nombre). Se borra al bloquear la app o con «Cambiar usuario».
static VENDEDOR: Mutex<Option<HashMap<String, (i64, String)>>> = Mutex::new(None);

// ---------- Núcleo (sin Tauri: lo usan las pruebas) ----------

fn azar<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

fn derivar(pin: &str, sal: &[u8], iter: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(pin.as_bytes(), sal, iter, &mut out);
    out
}

/// AES-256-GCM: nonce (12) + cifrado.
fn cerrar(llave: &[u8; 32], datos: &[u8]) -> Result<Vec<u8>, String> {
    let n = azar::<12>()?;
    let c = Aes256Gcm::new(llave.into()).encrypt(Nonce::from_slice(&n), datos).map_err(|_| "No se pudo cifrar".to_string())?;
    Ok([n.as_slice(), &c].concat())
}

fn abrir_con(llave: &[u8; 32], sobre: &[u8]) -> Option<Vec<u8>> {
    if sobre.len() < 12 + 16 {
        return None;
    }
    Aes256Gcm::new(llave.into()).decrypt(Nonce::from_slice(&sobre[..12]), &sobre[12..]).ok()
}

fn a32(v: Vec<u8>) -> Option<[u8; 32]> {
    v.try_into().ok()
}

pub(crate) fn abrir_base(ruta: &Path) -> Result<Connection, String> {
    let c = Connection::open(ruta).map_err(|e| format!("No se pudo abrir la copia local: {e}"))?;
    c.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS meta (clave TEXT PRIMARY KEY, valor TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS copia (id INTEGER PRIMARY KEY CHECK (id = 1), sobre BLOB NOT NULL);
         CREATE TABLE IF NOT EXISTS bloque (id INTEGER PRIMARY KEY, prefijo TEXT NOT NULL, desde INTEGER NOT NULL,
             hasta INTEGER NOT NULL, vence TEXT NOT NULL DEFAULT '', usado_hasta INTEGER NOT NULL,
             estado TEXT NOT NULL DEFAULT 'activo');
         CREATE TABLE IF NOT EXISTS venta (id INTEGER PRIMARY KEY AUTOINCREMENT, encf TEXT NOT NULL UNIQUE,
             creada TEXT NOT NULL, sobre BLOB NOT NULL, subida INTEGER NOT NULL DEFAULT 0);
         CREATE TABLE IF NOT EXISTS tomado (encf TEXT PRIMARY KEY, bloque INTEGER NOT NULL, en INTEGER NOT NULL);",
    )
    .map_err(|e| format!("No se pudo preparar la copia local: {e}"))?;
    Ok(c)
}

fn meta(c: &Connection, k: &str) -> Option<String> {
    c.query_row("SELECT valor FROM meta WHERE clave = ?1", [k], |r| r.get(0)).optional().ok().flatten()
}

fn poner(c: &Connection, k: &str, v: &str) -> Result<(), String> {
    c.execute("INSERT INTO meta (clave, valor) VALUES (?1, ?2) ON CONFLICT(clave) DO UPDATE SET valor = excluded.valor", params![k, v])
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn quitar(c: &Connection, k: &str) -> Result<(), String> {
    c.execute("DELETE FROM meta WHERE clave = ?1", [k]).map(|_| ()).map_err(|e| e.to_string())
}

/// Crea el par de llaves la primera vez. Devuelve la llave de rescate nueva (para el servidor), o None si ya había.
pub(crate) fn asegurar_llaves(c: &Connection) -> Result<Option<[u8; 32]>, String> {
    if meta(c, "pub").is_some() {
        return Ok(None);
    }
    let priv_ = azar::<32>()?;
    let publica = SecretKey::from(priv_).public_key();
    let rescate = azar::<32>()?;
    let tx = c.unchecked_transaction().map_err(|e| e.to_string())?;
    poner(&tx, "pub", &B64.encode(publica.as_bytes()))?;
    poner(&tx, "priv_rescate", &B64.encode(cerrar(&rescate, &priv_)?))?;
    poner(&tx, "rescate_local", &B64.encode(rescate))?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(Some(rescate))
}

/// Guarda la copia (JSON) cifrada para la llave pública. No necesita el PIN.
pub(crate) fn guardar_copia(c: &Connection, copia: &Value) -> Result<(), String> {
    let publica = meta(c, "pub").and_then(|p| B64.decode(p).ok()).and_then(a32).ok_or("La copia local no tiene llave")?;
    let datos = serde_json::to_vec(copia).map_err(|e| e.to_string())?;
    if datos.len() > MAX_COPIA {
        return Err("La copia es demasiado grande para guardarla en esta computadora.".into());
    }
    let sobre = PublicKey::from(publica).seal(&mut crypto_box::aead::OsRng, &datos).map_err(|_| "No se pudo cifrar la copia".to_string())?;
    let cuenta = |k: &str| copia.get(k).and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    let tx = c.unchecked_transaction().map_err(|e| e.to_string())?;
    tx.execute("INSERT INTO copia (id, sobre) VALUES (1, ?1) ON CONFLICT(id) DO UPDATE SET sobre = excluded.sobre", [&sobre])
        .map_err(|e| e.to_string())?;
    // Solo lo que se muestra sin abrir: fecha y cantidades (nunca nombres ni precios)
    poner(&tx, "copia_fecha", copia.get("fecha").and_then(|v| v.as_str()).unwrap_or(""))?;
    poner(&tx, "copia_productos", &cuenta("productos").to_string())?;
    poner(&tx, "copia_clientes", &cuenta("clientes").to_string())?;
    tx.commit().map_err(|e| e.to_string())
}

/// Abre la llave privada con el PIN. Si aún no tiene copia con el PIN y la llave se puede abrir de otra forma
/// (llave de rescate todavía en la PC, o ya abierta por un administrador), la cifra con este PIN.
pub(crate) fn abrir_con_pin(c: &Connection, pin: &str, ya_abierta: Option<[u8; 32]>) -> Result<Option<[u8; 32]>, String> {
    if meta(c, "pub").is_none() {
        return Ok(None);
    }
    if let Some(s) = meta(c, "priv_pin").and_then(|v| B64.decode(v).ok()) {
        if s.len() > 20 {
            let iter = meta(c, "priv_pin_iter").and_then(|v| v.parse().ok()).unwrap_or(ITERACIONES);
            if let Some(p) = abrir_con(&derivar(pin, &s[..16], iter), &s[16..]).and_then(a32) {
                return Ok(Some(p));
            }
        }
        // El PIN cambió (se quitaron todos los certificados): sirve la llave si ya está abierta; si no, rescate.
        if ya_abierta.is_none() && meta(c, "rescate_local").is_none() {
            return Ok(None);
        }
    }
    let p = match ya_abierta {
        Some(p) => Some(p),
        None => meta(c, "rescate_local").and_then(|r| B64.decode(r).ok()).and_then(a32).and_then(|r| abrir_rescate(c, &r)),
    };
    let Some(p) = p else { return Ok(None) };
    let sal = azar::<16>()?;
    let sobre = cerrar(&derivar(pin, &sal, ITERACIONES), &p)?;
    poner(c, "priv_pin", &B64.encode([sal.as_slice(), &sobre].concat()))?;
    poner(c, "priv_pin_iter", &ITERACIONES.to_string())?;
    limpiar_rescate_local(c)?;
    Ok(Some(p))
}

/// La llave privada con la llave de rescate (comprobando que corresponde a la pública guardada).
pub(crate) fn abrir_rescate(c: &Connection, rescate: &[u8; 32]) -> Option<[u8; 32]> {
    let s = meta(c, "priv_rescate").and_then(|v| B64.decode(v).ok())?;
    let p = abrir_con(rescate, &s).and_then(a32)?;
    let publica = meta(c, "pub").and_then(|v| B64.decode(v).ok()).and_then(a32)?;
    (SecretKey::from(p).public_key().as_bytes() == &publica).then_some(p)
}

/// La llave de rescate sale de la PC cuando el servidor ya la tiene y existe la copia con el PIN.
fn limpiar_rescate_local(c: &Connection) -> Result<(), String> {
    if meta(c, "rescate_confirmado").is_some() && meta(c, "priv_pin").is_some() {
        quitar(c, "rescate_local")?;
    }
    Ok(())
}

pub(crate) fn confirmar_rescate(c: &Connection) -> Result<(), String> {
    poner(c, "rescate_confirmado", "1")?;
    limpiar_rescate_local(c)
}

/// La copia descifrada con la llave privada.
pub(crate) fn leer_copia(c: &Connection, priv_: &[u8; 32]) -> Result<Value, String> {
    let sobre: Vec<u8> = c
        .query_row("SELECT sobre FROM copia WHERE id = 1", [], |r| r.get(0))
        .optional()
        .map_err(|e| e.to_string())?
        .ok_or("Esta computadora todavía no tiene copia para vender sin conexión.")?;
    let datos = SecretKey::from(*priv_).unseal(&sobre).map_err(|_| "La copia local no se pudo abrir.".to_string())?;
    serde_json::from_slice(&datos).map_err(|e| e.to_string())
}

pub(crate) fn estado_base(c: &Connection) -> Value {
    let num = |k: &str| meta(c, k).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    json!({
        "tiene_copia": meta(c, "copia_fecha").is_some(),
        "fecha": meta(c, "copia_fecha").unwrap_or_default(),
        "productos": num("copia_productos"),
        "clientes": num("copia_clientes"),
        "rescate_pendiente": meta(c, "rescate_confirmado").is_none() && meta(c, "pub").is_some(),
        "con_pin": meta(c, "priv_pin").is_some(),
        "pendientes": ventas_pendientes(c),
    })
}

// ---------- F9-03: bloques de e-NCF de esta PC ----------
// Los números no son secretos: van sin cifrar para poder contarlos y pedir más sin el PIN.

/// e-NCF de 13 caracteres: tipo (E31, E32) y 10 dígitos.
pub(crate) fn formatear_encf(prefijo: &str, n: i64) -> String {
    format!("{prefijo}{n:010}")
}

/// Agrega los bloques que manda el servidor (sin tocar lo ya usado) y cierra los que el servidor ya no tiene activos
/// (un administrador los devolvió, o se agotaron).
pub(crate) fn guardar_bloques(c: &Connection, bloques: &[Value]) -> Result<(), String> {
    let tx = c.unchecked_transaction().map_err(|e| e.to_string())?;
    let mut activos = Vec::new();
    for b in bloques {
        let (Some(id), Some(pref), Some(desde), Some(hasta)) = (
            b.get("id").and_then(|v| v.as_i64()),
            b.get("prefijo").and_then(|v| v.as_str()),
            b.get("desde").and_then(|v| v.as_i64()),
            b.get("hasta").and_then(|v| v.as_i64()),
        ) else {
            return Err("Bloque de e-NCF incompleto".into());
        };
        if !matches!(pref, "E31" | "E32") || desde < 1 || hasta < desde || hasta > 9_999_999_999 {
            return Err("Bloque de e-NCF no válido".into());
        }
        let vence = b.get("vence").and_then(|v| v.as_str()).unwrap_or("");
        tx.execute(
            "INSERT INTO bloque (id, prefijo, desde, hasta, vence, usado_hasta) VALUES (?1, ?2, ?3, ?4, ?5, ?3 - 1)
             ON CONFLICT(id) DO UPDATE SET vence = excluded.vence",
            params![id, pref, desde, hasta, vence],
        )
        .map_err(|e| e.to_string())?;
        activos.push(id.to_string());
    }
    let lista = if activos.is_empty() { "0".to_string() } else { activos.join(",") };
    tx.execute(&format!("UPDATE bloque SET estado = 'cerrado' WHERE estado = 'activo' AND id NOT IN ({lista})"), [])
        .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())
}

/// Lo que se le cuenta al servidor: por tipo, los bloques que tiene y cuántos números le quedan; y lo usado por bloque.
pub(crate) fn resumen_bloques(c: &Connection) -> Result<Value, String> {
    let mut tengo = json!({ "E31": { "ids": [], "restantes": 0 }, "E32": { "ids": [], "restantes": 0 } });
    let mut usados = serde_json::Map::new();
    let mut st = c
        .prepare("SELECT id, prefijo, hasta, usado_hasta, desde FROM bloque WHERE estado = 'activo' ORDER BY desde")
        .map_err(|e| e.to_string())?;
    let filas = st
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?)))
        .map_err(|e| e.to_string())?;
    for f in filas {
        let (id, pref, hasta, usado, desde) = f.map_err(|e| e.to_string())?;
        if let Some(t) = tengo.get_mut(&pref) {
            if let Some(a) = t["ids"].as_array_mut() {
                a.push(json!(id));
            }
            t["restantes"] = json!(t["restantes"].as_i64().unwrap_or(0) + (hasta - usado));
        }
        if usado >= desde {
            usados.insert(id.to_string(), json!(usado));
        }
    }
    Ok(json!({ "tengo": tengo, "usados": usados }))
}

/// Toma el siguiente e-NCF del tipo (el bloque más viejo primero). El número queda gastado aunque la venta no se
/// termine: nunca se repite. Devuelve (e-NCF, vencimiento de la secuencia).
pub(crate) fn tomar_encf(c: &Connection, prefijo: &str) -> Result<(String, String), String> {
    let tx = c.unchecked_transaction().map_err(|e| e.to_string())?;
    let fila: Option<(i64, i64, String)> = tx
        .query_row(
            "SELECT id, usado_hasta + 1, vence FROM bloque WHERE prefijo = ?1 AND estado = 'activo' AND usado_hasta < hasta ORDER BY desde LIMIT 1",
            [prefijo],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((id, n, vence)) = fila else {
        return Err(format!("No quedan e-NCF {prefijo} reservados en esta computadora. Conéctate a internet para recibir más."));
    };
    tx.execute("UPDATE bloque SET usado_hasta = ?1 WHERE id = ?2", params![n, id]).map_err(|e| e.to_string())?;
    // F9-06: queda anotado hasta que la venta se guarde; si se corta antes, se informa para anularlo
    let encf = formatear_encf(prefijo, n);
    tx.execute("INSERT OR REPLACE INTO tomado (encf, bloque, en) VALUES (?1, ?2, ?3)", params![encf, id, chrono::Utc::now().timestamp()])
        .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok((encf, vence))
}

/// F9-06: la venta no se terminó (falló la firma o al guardar): si nadie tomó un número después, se devuelve y lo usa la
/// siguiente venta. Si no se puede devolver, queda en «tomado» y se informa para anularlo.
pub(crate) fn devolver_encf(c: &Connection, encf: &str) -> bool {
    let Some(n) = encf.get(3..).and_then(|s| s.parse::<i64>().ok()) else { return false };
    let Ok(tx) = c.unchecked_transaction() else { return false };
    let bloque: Option<i64> = tx.query_row("SELECT bloque FROM tomado WHERE encf = ?1", [encf], |r| r.get(0)).optional().ok().flatten();
    let Some(bloque) = bloque else { return false };
    let devuelto = tx
        .execute("UPDATE bloque SET usado_hasta = ?1 - 1 WHERE id = ?2 AND usado_hasta = ?1 AND estado = 'activo'", params![n, bloque])
        .unwrap_or(0)
        == 1;
    if devuelto {
        let _ = tx.execute("DELETE FROM tomado WHERE encf = ?1", [encf]);
    }
    tx.commit().is_ok() && devuelto
}

/// Cuánto espera un número tomado antes de darse por perdido (la venta puede estar firmándose en ese momento).
const TOMADO_ESPERA_SEG: i64 = 120;

/// F9-06: e-NCF tomados que no terminaron en venta, para el servidor: [{encf}].
pub(crate) fn perdidos(c: &Connection, ahora: i64) -> Vec<Value> {
    let Ok(mut st) = c.prepare("SELECT encf FROM tomado WHERE en <= ?1 AND encf NOT IN (SELECT encf FROM venta) ORDER BY encf LIMIT 200") else {
        return vec![];
    };
    st.query_map([ahora - TOMADO_ESPERA_SEG], |r| r.get::<_, String>(0))
        .map(|f| f.flatten().map(|e| json!({ "encf": e })).collect())
        .unwrap_or_default()
}

/// El servidor ya los tiene para anular: no se vuelven a mandar.
pub(crate) fn perdidos_recibidos(c: &Connection, encfs: &[String]) -> Result<(), String> {
    for e in encfs {
        c.execute("DELETE FROM tomado WHERE encf = ?1", [e]).map_err(|e| e.to_string())?;
    }
    Ok(())
}

// ---------- F9-04: emitir una venta sin conexión ----------

/// Límite sin subir (decisión F9-01): aviso a las 24 h y bloqueo a las 72 h desde la última copia bajada con conexión.
pub(crate) const AVISO_HORAS: i64 = 24;
pub(crate) const BLOQUEO_HORAS: i64 = 72;

/// Horas desde la última copia (None si la fecha no se entiende).
pub(crate) fn horas_sin_conexion(copia: &Value, ahora: chrono::DateTime<chrono::FixedOffset>) -> Option<i64> {
    let f = copia.get("fecha").and_then(|v| v.as_str())?;
    let d = chrono::DateTime::parse_from_rfc3339(f).ok()?;
    Some((ahora - d).num_hours())
}

/// rawurlencode de PHP (RFC 3986): todo menos letras, dígitos y -_.~
fn url_cod(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

/// URL del QR (ecf_dgii_url_timbre): E32 de menos de RD$250,000 va a ConsultaTimbreFC con menos datos.
pub(crate) fn url_qr(copia: &Value, encf: &str, rnc_comprador: &str, fecha_emision: &str, total: f64, fecha_firma: &str, codigo: &str) -> String {
    let base = |k: &str| copia.pointer(&format!("/qr/{k}")).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let rnc = copia.pointer("/empresa/rnc_sistema").and_then(|v| v.as_str()).unwrap_or("");
    let monto = format!("{total:.2}");
    let q: Vec<(&str, String)> = if encf.starts_with("E32") && total < 250000.0 {
        vec![("RncEmisor", rnc.into()), ("ENCF", encf.into()), ("MontoTotal", monto), ("CodigoSeguridad", codigo.into())]
    } else {
        let mut v = vec![("RncEmisor", rnc.to_string())];
        if !rnc_comprador.is_empty() {
            v.push(("RncComprador", rnc_comprador.into()));
        }
        v.extend([("ENCF", encf.into()), ("FechaEmision", fecha_emision.into()), ("MontoTotal", monto), ("FechaFirma", fecha_firma.into()), ("CodigoSeguridad", codigo.into())]);
        v
    };
    let url = if encf.starts_with("E32") && total < 250000.0 { base("timbre_fc") } else { base("timbre") };
    format!("{url}?{}", q.iter().map(|(k, v)| format!("{k}={}", url_cod(v))).collect::<Vec<_>>().join("&"))
}

/// El siguiente e-NCF del tipo sin gastarlo (para revisar la venta antes de tomar el número).
fn ver_encf(c: &Connection, prefijo: &str) -> Option<(String, String)> {
    c.query_row(
        "SELECT usado_hasta + 1, vence FROM bloque WHERE prefijo = ?1 AND estado = 'activo' AND usado_hasta < hasta ORDER BY desde LIMIT 1",
        [prefijo],
        |r| Ok((formatear_encf(prefijo, r.get(0)?), r.get::<_, String>(1)?)),
    )
    .optional()
    .ok()
    .flatten()
}

/// Firma el XML y devuelve (XML firmado, código de seguridad). En la app, firma::firmar_interno; en las pruebas, una falsa.
pub(crate) type Firmar<'a> = dyn FnMut(&str) -> Result<(String, String), String> + 'a;

/// Arma la venta con los datos de la copia (precio, ITBIS y nombre salen de ahí, no de la pantalla), toma el e-NCF,
/// la firma con `firmar` y la guarda cifrada. `pedido`: {cliente: {id} | {rnc, nombre}, lineas: [{id, cantidad, descuento}],
/// cobro, recibido, usuario}. Devuelve lo que se imprime.
pub(crate) fn emitir_nucleo(
    c: &Connection,
    copia: &Value,
    pedido: &Value,
    fecha: &str,
    fecha_hora_firma: &str,
    firmar: &mut Firmar,
) -> Result<Value, String> {
    let productos = copia.get("productos").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut lineas = Vec::new();
    for l in pedido.get("lineas").and_then(|v| v.as_array()).ok_or("La venta no tiene productos")? {
        let id = l.get("id").and_then(|v| v.as_i64()).ok_or("Producto sin identificador")?;
        let p = productos.iter().find(|p| p.get("id").and_then(|v| v.as_i64()) == Some(id)).ok_or("Un producto ya no está en la copia de esta computadora.")?;
        let mut cant = l.get("cantidad").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let minimo = p.get("minimo").and_then(|v| v.as_f64()).unwrap_or(0.0);
        if minimo > 0.0 && cant > 0.0 && cant < minimo {
            cant = minimo; // como la venta rápida: se cobra la cantidad mínima
        }
        if !p.get("dec").and_then(|v| v.as_bool()).unwrap_or(true) && (cant - cant.round()).abs() > 0.00001 {
            return Err(format!("«{}» se vende por unidades enteras.", p.get("nombre").and_then(|v| v.as_str()).unwrap_or("")));
        }
        lineas.push(json!({
            "id": id,
            "nombre": p.get("nombre").cloned().unwrap_or(Value::from("")),
            "cantidad": cant,
            "precio": p.get("precio").cloned().unwrap_or(Value::from(0)),
            "itebis": p.get("itebis").cloned().unwrap_or(Value::from(0)),
            "descuento": l.get("descuento").and_then(|v| v.as_f64()).unwrap_or(0.0).clamp(0.0, 100.0),
            "unidad": p.get("unidad").cloned().unwrap_or(Value::from("43")),
            "uabrev": p.get("uabrev").cloned().unwrap_or(Value::from("")),
            "servicio": p.get("servicio").cloned().unwrap_or(Value::from(false)),
        }));
    }
    // Cliente de la copia, o uno nuevo básico (nombre y RNC) que se crea al subir
    let pc = pedido.get("cliente").cloned().unwrap_or(Value::Null);
    let cliente = match pc.get("id").and_then(|v| v.as_i64()).filter(|i| *i > 0) {
        Some(id) => {
            let cl = copia.get("clientes").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|x| x.get("id").and_then(|v| v.as_i64()) == Some(id)).cloned());
            let mut cl = cl.ok_or("Ese cliente ya no está en la copia de esta computadora.")?;
            cl["nuevo"] = Value::from(false);
            cl
        }
        None => {
            let rnc: String = pc.get("rnc").and_then(|v| v.as_str()).unwrap_or("").chars().filter(|c| c.is_ascii_digit()).collect();
            let nombre = pc.get("nombre").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            json!({ "id": 0, "rnc": rnc, "nombre": nombre, "telefono": "", "email": "", "direccion": "", "nuevo": !nombre.is_empty() || !rnc.is_empty() })
        }
    };
    let rnc = cliente.get("rnc").and_then(|v| v.as_str()).unwrap_or("").to_string();
    // Como la venta rápida: con RNC o cédula es crédito fiscal; sin, consumo
    let prefijo = if matches!(rnc.len(), 9 | 11) { "E31" } else { "E32" };
    let cobro = pedido.get("cobro").and_then(|v| v.as_str()).unwrap_or("efectivo");
    let cobros = copia.get("cobros").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if !cobros.iter().any(|x| x.as_str() == Some(cobro)) {
        return Err("Sin conexión solo se cobra en efectivo, tarjeta o transferencia.".into());
    }
    let empresa = copia.get("empresa").cloned().unwrap_or(Value::Null);
    let armar_con = |encf: &str, vence: &str| {
        let vence = if vence.is_empty() { empresa.get("ecf_secuencia_vence").and_then(|v| v.as_str()).unwrap_or("") } else { vence };
        let venta = json!({ "encf": encf, "fecha": fecha, "vence": vence, "cobro": cobro, "cliente": cliente, "lineas": lineas });
        crate::venta::armar(&empresa, &venta, fecha_hora_firma).map(|(x, t)| (x, t, venta))
    };
    // Primero se revisa con el número que tocaría; así un error no gasta un e-NCF
    let (encf_previo, vence_previo) = ver_encf(c, prefijo).ok_or_else(|| format!("No quedan e-NCF {prefijo} reservados en esta computadora. Conéctate a internet para recibir más."))?;
    armar_con(&encf_previo, &vence_previo)?;
    let (encf, vence) = tomar_encf(c, prefijo)?;
    // F9-06: si algo falla desde aquí hasta guardar, el número se devuelve (o queda para anular si ya no se puede)
    let devolver = |_: &String| {
        devolver_encf(c, &encf);
    };
    let (xml, t, venta) = armar_con(&encf, &vence).inspect_err(devolver)?;
    let (firmado, codigo) = firmar(&xml).inspect_err(devolver)?;
    let fecha_dgii = format!("{}-{}-{}", &fecha[8..10], &fecha[5..7], &fecha[0..4]);
    let qr = url_qr(copia, &encf, &rnc, &fecha_dgii, t.total, fecha_hora_firma, &codigo);
    let recibido = pedido.get("recibido").and_then(|v| v.as_f64()).unwrap_or(0.0);
    let devuelta = if cobro == "efectivo" && recibido > t.total { crate::venta::redondear(recibido - t.total) } else { 0.0 };
    let resultado = json!({
        "encf": encf,
        "tipo": if prefijo == "E31" { "Crédito fiscal" } else { "Consumo" },
        "fecha": fecha,
        "fecha_hora_firma": fecha_hora_firma,
        "codigo_seguridad": codigo,
        "qr": qr,
        "vence": venta["vence"],
        "cliente": cliente,
        "lineas": lineas,
        "cobro": cobro,
        "recibido": recibido,
        "devuelta": devuelta,
        "usuario": pedido.get("usuario").cloned().unwrap_or(Value::from("")),
        "usuario_id": pedido.get("usuario_id").cloned().unwrap_or(Value::from(0)),
        "totales": { "gravado": t.gravado, "exento": t.exento, "itbis": t.itbis, "itbis18": t.itbis18, "itbis16": t.itbis16, "total": t.total },
        "empresa": empresa,
    });
    // Se guarda cifrado con lo firmado; se sube a la DGII y al servidor al volver la conexión (F9-05)
    let mut guardado = resultado.clone();
    guardado["xml_firmado"] = Value::from(firmado);
    guardar_venta(c, &encf, &guardado).inspect_err(devolver)?;
    Ok(resultado)
}

pub(crate) fn guardar_venta(c: &Connection, encf: &str, datos: &Value) -> Result<(), String> {
    let publica = meta(c, "pub").and_then(|p| B64.decode(p).ok()).and_then(a32).ok_or("La copia local no tiene llave")?;
    let sobre = PublicKey::from(publica)
        .seal(&mut crypto_box::aead::OsRng, &serde_json::to_vec(datos).map_err(|e| e.to_string())?)
        .map_err(|_| "No se pudo cifrar la venta".to_string())?;
    let tx = c.unchecked_transaction().map_err(|e| e.to_string())?;
    tx.execute("INSERT INTO venta (encf, creada, sobre) VALUES (?1, ?2, ?3)", params![encf, chrono::Local::now().to_rfc3339(), sobre])
        .map_err(|e| format!("No se pudo guardar la venta: {e}"))?;
    tx.execute("DELETE FROM tomado WHERE encf = ?1", [encf]).map_err(|e| e.to_string())?; // F9-06: ya tiene su venta
    tx.commit().map_err(|e| format!("No se pudo guardar la venta: {e}"))
}

pub(crate) fn ventas_pendientes(c: &Connection) -> i64 {
    c.query_row("SELECT COUNT(*) FROM venta WHERE subida = 0", [], |r| r.get(0)).unwrap_or(0)
}

// ---------- F9-05: subir las ventas al volver la conexión ----------

/// Ventas sin subir, abiertas con la llave privada, en orden de e-NCF. Sin los datos de la empresa ni el QR (el
/// servidor ya los tiene).
pub(crate) fn ventas_por_subir(c: &Connection, priv_: &[u8; 32], limite: usize) -> Result<Vec<Value>, String> {
    let mut st = c.prepare("SELECT encf, sobre FROM venta WHERE subida = 0 ORDER BY encf LIMIT ?1").map_err(|e| e.to_string())?;
    let filas = st
        .query_map(params![limite as i64], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))
        .map_err(|e| e.to_string())?;
    let llave = SecretKey::from(*priv_);
    let mut out = Vec::new();
    for f in filas {
        let (encf, sobre) = f.map_err(|e| e.to_string())?;
        let datos = llave.unseal(&sobre).map_err(|_| format!("La venta {encf} no se pudo abrir con la llave de esta computadora."))?;
        let mut v: Value = serde_json::from_slice(&datos).map_err(|e| e.to_string())?;
        if let Some(o) = v.as_object_mut() {
            o.remove("empresa");
            o.remove("qr");
        }
        out.push(v);
    }
    Ok(out)
}

/// Las que el servidor ya registró (o ya tenía) no se vuelven a mandar. Devuelve las que faltan.
pub(crate) fn marcar_subidas(c: &Connection, encfs: &[String]) -> Result<i64, String> {
    for e in encfs {
        c.execute("UPDATE venta SET subida = 1 WHERE encf = ?1", params![e]).map_err(|e| e.to_string())?;
    }
    Ok(ventas_pendientes(c))
}

/// F9-07: borra la copia de una PC retirada, solo si no le quedan ventas sin subir. Devuelve (borrada, pendientes).
pub(crate) fn retirar_copia(ruta: &Path) -> Result<(bool, i64), String> {
    if !ruta.exists() {
        return Ok((false, 0));
    }
    let n = ventas_pendientes(&abrir_base(ruta)?);
    if n > 0 {
        return Ok((false, n));
    }
    for sufijo in ["", "-wal", "-shm"] {
        let mut r = ruta.as_os_str().to_owned();
        r.push(sufijo);
        let r = PathBuf::from(r);
        if r.exists() {
            std::fs::remove_file(&r).map_err(|e| format!("No se pudo borrar la copia local: {e}"))?;
        }
    }
    Ok((true, 0))
}

// ---------- F9-08 (21-dic-2026): entrada con el PIN de venta de cada usuario ----------
// La copia trae «usuarios»: [{id, nombre, sal, iter, huella}] (huella = PBKDF2-SHA256 del PIN, igual que
// offline_pin_huella en sistema/offline-helper.php). 5 fallos seguidos: espera de 5 minutos que se dobla con cada fallo
// más (hasta 1 hora); los fallos se le cuentan al servidor para avisar al administrador.

const PIN_FALLOS_MAX: i64 = 5;
const PIN_ESPERA_SEG: i64 = 300;
const PIN_ESPERA_MAX_SEG: i64 = 3600;

fn hex_a_bytes(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

fn bytes_a_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Huella del PIN de venta (hex), como la calcula el servidor.
pub(crate) fn huella_pin_venta(pin: &str, sal_hex: &str, iter: u32) -> Option<String> {
    let sal = hex_a_bytes(sal_hex)?;
    Some(bytes_a_hex(&derivar(pin, &sal, iter)))
}

fn iguales(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Lista para la pantalla (sin huellas). None: copia de antes del PIN de venta.
pub(crate) fn usuarios_publicos(copia: &Value) -> Option<Vec<Value>> {
    copia.get("usuarios").and_then(|v| v.as_array()).map(|a| {
        a.iter().map(|u| json!({ "id": u.get("id").cloned().unwrap_or(Value::Null), "nombre": u.get("nombre").cloned().unwrap_or(json!("")) })).collect()
    })
}

/// Fallos de PIN de venta para contarle al servidor: [{id, nombre, veces, fecha}] (los últimos 30).
pub(crate) fn pin_fallos(c: &Connection) -> Value {
    meta(c, "pinv_reporte").and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!([]))
}

fn anotar_fallo(c: &Connection, id: i64, nombre: &str, veces: i64, hoy: &str) -> Result<(), String> {
    let mut lista = pin_fallos(c).as_array().cloned().unwrap_or_default();
    match lista.iter_mut().find(|f| f["id"].as_i64() == Some(id) && f["fecha"].as_str() == Some(hoy)) {
        Some(f) => f["veces"] = json!(f["veces"].as_i64().unwrap_or(0).max(veces)),
        None => lista.push(json!({ "id": id, "nombre": nombre, "veces": veces, "fecha": hoy })),
    }
    let desde = lista.len().saturating_sub(30);
    poner(c, "pinv_reporte", &Value::Array(lista.split_off(desde)).to_string())
}

/// Revisa el PIN de venta del usuario `id`. `ahora` en segundos (Unix), `hoy` = AAAA-MM-DD. Devuelve {id, nombre}.
pub(crate) fn entrar_usuario(c: &Connection, copia: &Value, id: i64, pin: &str, ahora: i64, hoy: &str) -> Result<Value, String> {
    let u = copia
        .get("usuarios")
        .and_then(|v| v.as_array())
        .and_then(|a| a.iter().find(|u| u.get("id").and_then(|v| v.as_i64()) == Some(id)))
        .ok_or("Ese usuario no puede vender sin conexión en esta computadora.")?;
    let nombre = u.get("nombre").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let clave = format!("pinv_{id}");
    let est: Value = meta(c, &clave).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}));
    let fallos = est["fallos"].as_i64().unwrap_or(0);
    let hasta = est["hasta"].as_i64().unwrap_or(0);
    if hasta > ahora {
        let min = (hasta - ahora + 59) / 60;
        return Err(format!("Demasiados intentos con el PIN de {nombre}. Espera {min} minuto(s) y vuelve a intentar."));
    }
    let sal = u.get("sal").and_then(|v| v.as_str()).unwrap_or("");
    let iter = u.get("iter").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let esperada = u.get("huella").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
    let ok = iter > 0 && huella_pin_venta(pin, sal, iter).map(|h| iguales(h.as_bytes(), esperada.as_bytes())).unwrap_or(false);
    if ok {
        quitar(c, &clave)?;
        return Ok(json!({ "id": id, "nombre": nombre }));
    }
    let fallos = fallos + 1;
    if fallos >= PIN_FALLOS_MAX {
        let espera = (PIN_ESPERA_SEG << (fallos - PIN_FALLOS_MAX).min(4)).min(PIN_ESPERA_MAX_SEG);
        poner(c, &clave, &json!({ "fallos": fallos, "hasta": ahora + espera }).to_string())?;
        anotar_fallo(c, id, &nombre, fallos, hoy)?;
        return Err(format!("PIN incorrecto. Por seguridad, espera {} minutos. Se le avisará al administrador.", espera / 60));
    }
    poner(c, &clave, &json!({ "fallos": fallos, "hasta": 0 }).to_string())?;
    let quedan = PIN_FALLOS_MAX - fallos;
    Err(format!("PIN incorrecto. Te queda{} {quedan} intento{} antes de esperar.", if quedan == 1 { "" } else { "n" }, if quedan == 1 { "" } else { "s" }))
}

// ---------- Con Tauri ----------

fn carpeta(app: &AppHandle) -> Result<PathBuf, String> {
    let d = app.path().app_config_dir().map_err(|e| e.to_string())?.join("offline");
    std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    Ok(d)
}

fn base_de(app: &AppHandle, rnc: &str) -> Result<Connection, String> {
    abrir_base(&carpeta(app)?.join(format!("{rnc}.db")))
}

/// RNC con certificado en esta PC (solo esas empresas venden sin conexión: tienen que firmar).
fn empresa_con_cert(app: &AppHandle, empresa: &str) -> Result<String, String> {
    let rnc = crate::firma::rnc_valido(empresa)?;
    crate::firma::huella_de(app, &rnc)
        .map(|_| rnc.clone())
        .ok_or_else(|| format!("La empresa con RNC {rnc} no tiene su certificado en esta computadora."))
}

fn abierta(rnc: &str) -> Option<[u8; 32]> {
    ABIERTAS.lock().ok().and_then(|g| g.as_ref().and_then(|m| m.get(rnc).copied()))
}

fn guardar_abierta(rnc: &str, p: [u8; 32]) {
    if let Ok(mut g) = ABIERTAS.lock() {
        g.get_or_insert_with(HashMap::new).insert(rnc.to_string(), p);
    }
}

/// Al quitar la autorización del PIN (src/pin.rs).
pub(crate) fn cerrar_todas() {
    if let Ok(mut g) = ABIERTAS.lock() {
        *g = None;
    }
    if let Ok(mut g) = VENDEDOR.lock() {
        *g = None;
    }
}

fn vendedor(rnc: &str) -> Option<(i64, String)> {
    VENDEDOR.lock().ok().and_then(|g| g.as_ref().and_then(|m| m.get(rnc).cloned()))
}

fn poner_vendedor(rnc: &str, v: Option<(i64, String)>) {
    if let Ok(mut g) = VENDEDOR.lock() {
        let m = g.get_or_insert_with(HashMap::new);
        match v {
            Some(v) => m.insert(rnc.to_string(), v),
            None => m.remove(rnc),
        };
    }
}

/// Con el PIN correcto (src/pin.rs): abre las copias de todas las empresas de esta PC.
pub(crate) fn al_verificar_pin(app: &AppHandle, pin: &str) {
    let Ok(d) = carpeta(app) else { return };
    let Ok(lista) = std::fs::read_dir(&d) else { return };
    for e in lista.flatten() {
        let ruta = e.path();
        if ruta.extension().and_then(|x| x.to_str()) != Some("db") {
            continue;
        }
        let Some(rnc) = ruta.file_stem().and_then(|s| s.to_str()).map(String::from) else { continue };
        if let Ok(c) = abrir_base(&ruta) {
            match abrir_con_pin(&c, pin, abierta(&rnc)) {
                Ok(Some(p)) => guardar_abierta(&rnc, p),
                Ok(None) => {}
                Err(err) => eprintln!("copia local {rnc}: {err}"),
            }
        }
    }
}

/// La copia abierta, para la pantalla de venta sin conexión (F9-04). Pide el PIN si hace falta.
pub(crate) fn copia_abierta(app: &AppHandle, empresa: &str) -> Result<Value, String> {
    let rnc = empresa_con_cert(app, empresa)?;
    if abierta(&rnc).is_none() {
        crate::pin::pedir_pin(app, "Abrir la venta sin conexión")?; // la copia solo se abre con el PIN, aunque la firma sea automática
    } else {
        crate::pin::asegurar_local(app, "Abrir la venta sin conexión")?;
    }
    let p = abierta(&rnc).ok_or("La copia de esta computadora no se abre con este PIN. Un administrador puede abrirla desde el panel con conexión.")?;
    leer_copia(&base_de(app, &rnc)?, &p)
}

/// Identificador de esta PC (lo crea la primera vez) y su nombre en Windows/Mac.
#[tauri::command]
pub fn offline_pc(app: AppHandle) -> Result<Value, String> {
    let ruta = carpeta(&app)?.join("pc.json");
    let guardado: Value = std::fs::read_to_string(&ruta).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null);
    let id = match guardado.get("pc").and_then(|v| v.as_str()) {
        Some(s) if s.len() == 36 => s.to_string(),
        _ => {
            let mut b = azar::<16>()?;
            b[6] = (b[6] & 0x0f) | 0x40;
            b[8] = (b[8] & 0x3f) | 0x80;
            let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
            let id = format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]);
            std::fs::write(&ruta, json!({ "pc": id }).to_string()).map_err(|e| e.to_string())?;
            id
        }
    };
    let nombre = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default();
    Ok(json!({ "pc": id, "nombre": nombre }))
}

/// Guarda la copia que trae el panel (assets/js/offline-puente.js). Sin PIN. La primera vez devuelve la llave de
/// rescate para el servidor; se repite hasta que el panel avisa con offline_rescate_confirmado.
#[tauri::command]
pub fn offline_copia_guardar(app: AppHandle, empresa: String, copia: Value) -> Result<Value, String> {
    let rnc = empresa_con_cert(&app, &empresa)?;
    let rnc_copia = copia.pointer("/empresa/rnc_sistema").and_then(|v| v.as_str()).unwrap_or("");
    if rnc_copia != rnc {
        return Err("La copia no es de esta empresa.".into());
    }
    let c = base_de(&app, &rnc)?;
    asegurar_llaves(&c)?;
    guardar_copia(&c, &copia)?;
    let mut e = estado_base(&c);
    if e["rescate_pendiente"] == json!(true) {
        e["rescate"] = json!(meta(&c, "rescate_local").unwrap_or_default());
    }
    Ok(e)
}

#[tauri::command]
pub fn offline_rescate_confirmado(app: AppHandle, empresa: String) -> Result<Value, String> {
    let rnc = empresa_con_cert(&app, &empresa)?;
    let c = base_de(&app, &rnc)?;
    confirmar_rescate(&c)?;
    Ok(estado_base(&c))
}

/// Lo que el panel puede saber de la copia sin abrirla: fecha y cantidades.
#[tauri::command]
pub fn offline_estado(app: AppHandle, empresa: String) -> Value {
    let Ok(rnc) = crate::firma::rnc_valido(&empresa) else {
        return json!({ "tiene_copia": false, "error": "Falta el RNC de la empresa." });
    };
    let ruta = match carpeta(&app) {
        Ok(d) => d.join(format!("{rnc}.db")),
        Err(e) => return json!({ "tiene_copia": false, "error": e }),
    };
    if !ruta.exists() {
        return json!({ "tiene_copia": false });
    }
    match abrir_base(&ruta) {
        Ok(c) => {
            let mut e = estado_base(&c);
            e["abierta"] = json!(abierta(&rnc).is_some() && crate::pin::minutos_local(&app) > 0);
            e
        }
        Err(err) => json!({ "tiene_copia": false, "error": err }),
    }
}

/// Un administrador trajo la llave de rescate del servidor: la app abre la copia de esa empresa. Al escribir el PIN
/// otra vez, la llave queda cifrada con el PIN nuevo.
#[tauri::command]
pub fn offline_rescatar(app: AppHandle, empresa: String, llave: String) -> Result<Value, String> {
    let rnc = empresa_con_cert(&app, &empresa)?;
    let c = base_de(&app, &rnc)?;
    let r = B64.decode(llave.trim()).ok().and_then(a32).ok_or("Llave de rescate no válida")?;
    let p = abrir_rescate(&c, &r).ok_or("Esa llave no corresponde a la copia de esta computadora.")?;
    guardar_abierta(&rnc, p);
    Ok(estado_base(&c))
}

// ---------- F9-04: ventana local «Vender sin conexión» (ui/venta.html) ----------

const VENTANA_VENTA: &str = "venta";

/// QR en SVG (sin librerías de internet: la ventana funciona sin conexión).
pub(crate) fn qr_svg(texto: &str) -> String {
    qrcode::QrCode::with_error_correction_level(texto.as_bytes(), qrcode::EcLevel::M)
        .map(|c| c.render::<qrcode::render::svg::Color>().min_dimensions(160, 160).quiet_zone(true).build())
        .unwrap_or_default()
}

/// Solo la ventana local de venta lee la copia o emite (nunca una página del servidor).
fn exigir_ventana_venta(w: &tauri::WebviewWindow) -> Result<(), String> {
    let url = w.url().map_err(|e| e.to_string())?;
    let local = url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost");
    if w.label() != VENTANA_VENTA || !local {
        return Err("La venta sin conexión solo funciona en su ventana de la app.".into());
    }
    Ok(())
}

/// Abre la ventana de venta (desde la pantalla «No hay conexión» de la app).
#[tauri::command]
pub async fn abrir_venta_offline(app: AppHandle) -> Result<(), String> {
    if let Some(w) = app.get_webview_window(VENTANA_VENTA) {
        let _ = w.unminimize();
        let _ = w.set_focus();
        return Ok(());
    }
    tauri::WebviewWindowBuilder::new(&app, VENTANA_VENTA, tauri::WebviewUrl::App("venta.html".into()))
        .title("Vender sin conexión")
        .inner_size(1180.0, 760.0)
        .min_inner_size(900.0, 600.0)
        .center()
        .build()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn cerrar_venta_offline(app: AppHandle) {
    if let Some(w) = app.get_webview_window(VENTANA_VENTA) {
        let _ = w.close();
    }
}

/// 21-dic-2026 (Erick: «me dijo que debía descargar»): el panel anota si esta PC quedó lista para vender sin internet y,
/// si no, por qué (falta el certificado, espera aprobación, sin e-NCF…). La venta sin internet lo muestra cuando no hay
/// copia. No lleva nada secreto: textos y cantidades.
#[tauri::command]
pub fn offline_motivo_guardar(app: AppHandle, empresa: String, estado: Value) -> Result<(), String> {
    let rnc = crate::firma::rnc_valido(&empresa)?;
    let ruta = carpeta(&app)?.join("motivos.json");
    let mut todo: Value = std::fs::read_to_string(&ruta).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| json!({}));
    if !todo.is_object() {
        todo = json!({});
    }
    let texto = |k: &str, max: usize| -> Value { json!(estado.get(k).and_then(|v| v.as_str()).unwrap_or("").chars().take(max).collect::<String>()) };
    let num = |k: &str| -> Value { json!(estado.get(k).and_then(|v| v.as_i64()).unwrap_or(0)) };
    todo[rnc.as_str()] = json!({
        "listo": estado.get("listo").and_then(|v| v.as_bool()).unwrap_or(false),
        "texto": texto("texto", 400),
        "nombre": texto("nombre", 150),
        "e32": num("e32"),
        "e31": num("e31"),
        "en": chrono::Local::now().to_rfc3339(),
    });
    std::fs::write(&ruta, todo.to_string()).map_err(|e| e.to_string())
}

/// Lo que anotó el panel por empresa (offline_motivo_guardar), para la ventana de venta sin internet.
#[tauri::command]
pub fn offline_motivos(app: AppHandle, window: tauri::WebviewWindow) -> Result<Value, String> {
    exigir_ventana_venta(&window)?;
    let ruta = carpeta(&app)?.join("motivos.json");
    Ok(std::fs::read_to_string(&ruta).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| json!({})))
}

/// Empresas de esta PC que pueden vender sin conexión (con certificado y copia), sin abrir nada.
#[tauri::command]
pub fn offline_empresas(app: AppHandle, window: tauri::WebviewWindow) -> Result<Value, String> {
    exigir_ventana_venta(&window)?;
    let g = crate::firma::leer_guardado(&app);
    let mut out = Vec::new();
    if let Some(certs) = g.get("certs").and_then(|v| v.as_object()) {
        for (rnc, e) in certs {
            let ruta = carpeta(&app)?.join(format!("{rnc}.db"));
            if !ruta.exists() {
                continue;
            }
            let c = abrir_base(&ruta)?;
            let mut est = estado_base(&c);
            if est["tiene_copia"] != json!(true) {
                continue;
            }
            est["rnc"] = json!(rnc);
            est["nombre"] = e.get("nombre").cloned().unwrap_or(json!(""));
            est["pendientes"] = json!(ventas_pendientes(&c));
            est["bloques"] = resumen_bloques(&c).map(|r| r["tengo"].clone()).unwrap_or(Value::Null);
            out.push(est);
        }
    }
    Ok(json!(out))
}

/// 1-ene-2027: para el aviso «sin internet» fuera del panel (init.js): cuántos e-NCF le quedan a esta PC, sumados.
/// Las páginas del servidor pueden pedirlo, así que no dice de qué empresas son (para eso, offline_empresas).
#[tauri::command]
pub fn offline_contingencia(app: AppHandle) -> Result<Value, String> {
    let g = crate::firma::leer_guardado(&app);
    let (mut e32, mut e31) = (0, 0);
    if let Some(certs) = g.get("certs").and_then(|v| v.as_object()) {
        for rnc in certs.keys() {
            let ruta = carpeta(&app)?.join(format!("{rnc}.db"));
            if !ruta.exists() {
                continue;
            }
            let c = abrir_base(&ruta)?;
            if estado_base(&c)["tiene_copia"] != json!(true) {
                continue;
            }
            let r = resumen_bloques(&c)?;
            e32 += r["tengo"]["E32"]["restantes"].as_i64().unwrap_or(0);
            e31 += r["tengo"]["E31"]["restantes"].as_i64().unwrap_or(0);
        }
    }
    Ok(json!({ "e32": e32, "e31": e31 }))
}

/// La copia abierta (pide el PIN) con lo que la pantalla necesita: productos, clientes, límites y e-NCF que quedan.
#[tauri::command]
pub async fn offline_venta_datos(app: AppHandle, window: tauri::WebviewWindow, empresa: String) -> Result<Value, String> {
    exigir_ventana_venta(&window)?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut copia = copia_abierta(&app, &empresa)?;
        let rnc = empresa_con_cert(&app, &empresa)?;
        let c = base_de(&app, &rnc)?;
        copia["horas_sin_conexion"] = json!(horas_sin_conexion(&copia, chrono::Local::now().fixed_offset()));
        copia["pendientes"] = json!(ventas_pendientes(&c));
        copia["bloques"] = resumen_bloques(&c)?["tengo"].clone();
        // F9-08: a la pantalla solo van nombres; las huellas de los PIN se quedan aquí
        match usuarios_publicos(&copia) {
            Some(lista) => {
                copia["usuarios"] = json!(lista);
                copia["vendedor"] = vendedor(&rnc).map(|(id, nombre)| json!({ "id": id, "nombre": nombre })).unwrap_or(Value::Null);
            }
            None => {
                if let Some(o) = copia.as_object_mut() {
                    o.remove("usuarios");
                }
            }
        }
        Ok(copia)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Emite la venta: revisa el límite de 72 h, toma el e-NCF, firma con el certificado de esta PC y la guarda.
#[tauri::command]
pub async fn offline_emitir(app: AppHandle, window: tauri::WebviewWindow, empresa: String, pedido: Value) -> Result<Value, String> {
    exigir_ventana_venta(&window)?;
    tauri::async_runtime::spawn_blocking(move || {
        let copia = copia_abierta(&app, &empresa)?;
        let ahora = chrono::Local::now();
        match horas_sin_conexion(&copia, ahora.fixed_offset()) {
            Some(h) if h < BLOQUEO_HORAS => {}
            _ => {
                return Err(format!(
                    "Llevas más de {BLOQUEO_HORAS} horas sin conexión: conéctate a internet para subir las ventas y poner al día la copia antes de seguir vendiendo."
                ))
            }
        }
        let rnc = empresa_con_cert(&app, &empresa)?;
        let c = base_de(&app, &rnc)?;
        // F9-08: la venta va a nombre de quien entró con su PIN de venta (no de lo que diga la pantalla)
        let mut pedido = pedido;
        if let Some(lista) = copia.get("usuarios").and_then(|v| v.as_array()) {
            let (id, nombre) = vendedor(&rnc).ok_or("Entra con tu PIN de venta para vender.")?;
            if !lista.iter().any(|u| u.get("id").and_then(|v| v.as_i64()) == Some(id)) {
                poner_vendedor(&rnc, None);
                return Err("Tu usuario ya no puede vender sin conexión en esta computadora.".into());
            }
            pedido["usuario"] = json!(nombre);
            pedido["usuario_id"] = json!(id);
        }
        let fecha = ahora.format("%Y-%m-%d").to_string();
        let fh = ahora.format("%d-%m-%Y %H:%M:%S").to_string();
        let mut r = emitir_nucleo(&c, &copia, &pedido, &fecha, &fh, &mut |xml| {
            let f = crate::firma::firmar_interno(&app, &rnc, xml, Some(fh.clone()), "venta-sin-conexion")?;
            Ok((f.xml, f.codigo_seguridad))
        })?;
        r["qr_svg"] = json!(qr_svg(r["qr"].as_str().unwrap_or("")));
        r["documento"] = copia.pointer(&format!("/documentos/{}", &r["encf"].as_str().unwrap_or("E32")[0..3])).cloned().unwrap_or(json!(""));
        r["logo"] = copia.get("logo").cloned().unwrap_or(json!(""));
        r["prueba"] = copia.get("prueba").cloned().unwrap_or(json!(false));
        r["carta"] = copia.get("carta").cloned().unwrap_or(json!({}));
        r["pendientes"] = json!(ventas_pendientes(&c));
        Ok(r)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// F9-05: hasta 20 ventas sin subir, para que el panel las mande al servidor. Pide el PIN si la copia no está abierta
/// (o la abrió un administrador con la llave de rescate).
#[tauri::command]
pub async fn offline_ventas_por_subir(app: AppHandle, empresa: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let rnc = empresa_con_cert(&app, &empresa)?;
        let c = base_de(&app, &rnc)?;
        if ventas_pendientes(&c) == 0 {
            return Ok(json!({ "ventas": [], "pendientes": 0 }));
        }
        if abierta(&rnc).is_none() {
            crate::pin::pedir_pin(&app, "Subir las ventas hechas sin conexión")?;
        }
        let p = abierta(&rnc).ok_or("Las ventas de esta computadora no se abren con este PIN. Un administrador puede abrirlas con la llave de rescate.")?;
        Ok(json!({ "ventas": ventas_por_subir(&c, &p, 20)?, "pendientes": ventas_pendientes(&c) }))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// F9-05: el servidor registró estas ventas.
#[tauri::command]
pub fn offline_ventas_subidas(app: AppHandle, empresa: String, encfs: Vec<String>) -> Result<Value, String> {
    let rnc = empresa_con_cert(&app, &empresa)?;
    let c = base_de(&app, &rnc)?;
    Ok(json!({ "pendientes": marcar_subidas(&c, &encfs)? }))
}

/// F9-07: un administrador retiró esta computadora. Con todo subido, se borra su copia y su llave abierta.
#[tauri::command]
pub fn offline_retirar(app: AppHandle, empresa: String) -> Result<Value, String> {
    let rnc = crate::firma::rnc_valido(&empresa)?;
    let (borrada, pendientes) = retirar_copia(&carpeta(&app)?.join(format!("{rnc}.db")))?;
    if borrada {
        if let Ok(mut g) = ABIERTAS.lock() {
            if let Some(m) = g.as_mut() {
                m.remove(&rnc);
            }
        }
    }
    Ok(json!({ "borrada": borrada, "pendientes": pendientes }))
}

/// F9-03: lo que el panel le cuenta al servidor para recibir bloques (sin PIN).
#[tauri::command]
pub fn offline_bloques(app: AppHandle, empresa: String) -> Result<Value, String> {
    let rnc = empresa_con_cert(&app, &empresa)?;
    let c = base_de(&app, &rnc)?;
    let mut r = resumen_bloques(&c)?;
    r["pin_fallos"] = pin_fallos(&c); // F9-08: el servidor avisa al administrador (una vez por usuario, PC y día)
    r["perdidos"] = json!(perdidos(&c, chrono::Utc::now().timestamp())); // F9-06: tomados sin venta, para anular
    Ok(r)
}

/// F9-08: entra a vender con el PIN de venta de un usuario de la copia.
#[tauri::command]
pub async fn offline_usuario_entrar(app: AppHandle, window: tauri::WebviewWindow, empresa: String, id: i64, pin: String) -> Result<Value, String> {
    exigir_ventana_venta(&window)?;
    tauri::async_runtime::spawn_blocking(move || {
        let copia = copia_abierta(&app, &empresa)?;
        let rnc = empresa_con_cert(&app, &empresa)?;
        let c = base_de(&app, &rnc)?;
        let ahora = chrono::Local::now();
        let r = entrar_usuario(&c, &copia, id, &pin, ahora.timestamp(), &ahora.format("%Y-%m-%d").to_string())?;
        poner_vendedor(&rnc, Some((id, r["nombre"].as_str().unwrap_or("").to_string())));
        Ok(r)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// F9-08: «Cambiar usuario»: el siguiente tiene que entrar con su PIN.
#[tauri::command]
pub fn offline_usuario_salir(app: AppHandle, window: tauri::WebviewWindow, empresa: String) -> Result<(), String> {
    exigir_ventana_venta(&window)?;
    poner_vendedor(&empresa_con_cert(&app, &empresa)?, None);
    Ok(())
}

/// F9-03: guarda los bloques activos que mandó el servidor.
#[tauri::command]
pub fn offline_bloques_guardar(app: AppHandle, empresa: String, bloques: Vec<Value>, recibidos: Option<Vec<String>>) -> Result<Value, String> {
    let rnc = empresa_con_cert(&app, &empresa)?;
    let c = base_de(&app, &rnc)?;
    guardar_bloques(&c, &bloques)?;
    perdidos_recibidos(&c, &recibidos.unwrap_or_default())?; // F9-06: el servidor ya los tiene para anular
    resumen_bloques(&c)
}

#[cfg(test)]
mod pruebas {
    use super::*;

    fn base() -> Connection {
        abrir_base(Path::new(":memory:")).unwrap()
    }

    fn copia() -> Value {
        json!({ "fecha": "2026-12-21T10:00:00-04:00", "empresa": { "rnc_sistema": "131000001" },
                "productos": [{ "id": 1, "nombre": "Tarjetas de presentación", "precio": 950.0 }], "clientes": [] })
    }

    #[test]
    fn la_copia_se_guarda_sin_pin_y_no_queda_legible() {
        let c = base();
        let rescate = asegurar_llaves(&c).unwrap().unwrap();
        assert!(asegurar_llaves(&c).unwrap().is_none(), "las llaves se crean una sola vez");
        guardar_copia(&c, &copia()).unwrap();
        let sobre: Vec<u8> = c.query_row("SELECT sobre FROM copia", [], |r| r.get(0)).unwrap();
        assert!(!String::from_utf8_lossy(&sobre).contains("Tarjetas"));
        let e = estado_base(&c);
        assert_eq!(e["productos"], 1);
        assert_eq!(e["rescate_pendiente"], true);
        let p = abrir_rescate(&c, &rescate).unwrap();
        assert_eq!(leer_copia(&c, &p).unwrap()["productos"][0]["nombre"], "Tarjetas de presentación");
    }

    #[test]
    fn el_pin_abre_la_copia_y_la_llave_de_rescate_sale_de_la_pc() {
        let c = base();
        asegurar_llaves(&c).unwrap();
        guardar_copia(&c, &copia()).unwrap();
        // Primer PIN: se cifra la llave con él (usando la llave de rescate que sigue en la PC)
        let p = abrir_con_pin(&c, "482915", None).unwrap().unwrap();
        assert!(meta(&c, "rescate_local").is_some(), "sin confirmar del servidor no se borra");
        confirmar_rescate(&c).unwrap();
        assert!(meta(&c, "rescate_local").is_none());
        assert_eq!(abrir_con_pin(&c, "482915", None).unwrap(), Some(p));
        assert_eq!(abrir_con_pin(&c, "999888", None).unwrap(), None, "otro PIN no abre");
        assert!(leer_copia(&c, &p).is_ok());
    }

    #[test]
    fn pin_olvidado_se_recupera_con_la_llave_del_servidor() {
        let c = base();
        let rescate = asegurar_llaves(&c).unwrap().unwrap();
        guardar_copia(&c, &copia()).unwrap();
        abrir_con_pin(&c, "482915", None).unwrap().unwrap();
        confirmar_rescate(&c).unwrap();
        // PIN nuevo sin la llave: no abre
        assert_eq!(abrir_con_pin(&c, "713264", None).unwrap(), None);
        // El administrador trae la llave de rescate; al escribir el PIN nuevo queda cifrada con él
        let p = abrir_rescate(&c, &rescate).unwrap();
        assert_eq!(abrir_con_pin(&c, "713264", Some(p)).unwrap(), Some(p));
        assert_eq!(abrir_con_pin(&c, "713264", None).unwrap(), Some(p));
        assert_eq!(abrir_con_pin(&c, "482915", None).unwrap(), None, "el PIN viejo ya no sirve");
        assert!(abrir_rescate(&c, &[7u8; 32]).is_none(), "otra llave no abre");
    }

    #[test]
    fn los_e_ncf_salen_en_orden_sin_repetirse_y_se_piden_mas() {
        let c = base();
        guardar_bloques(&c, &[json!({ "id": 7, "prefijo": "E32", "desde": 101, "hasta": 103, "vence": "" }),
                               json!({ "id": 3, "prefijo": "E31", "desde": 41, "hasta": 65, "vence": "2027-12-31" })]).unwrap();
        assert_eq!(tomar_encf(&c, "E32").unwrap().0, "E320000000101");
        assert_eq!(tomar_encf(&c, "E31").unwrap(), ("E310000000041".to_string(), "2027-12-31".to_string()));
        let r = resumen_bloques(&c).unwrap();
        assert_eq!(r["tengo"]["E32"]["restantes"], 2);
        assert_eq!(r["tengo"]["E31"]["restantes"], 24);
        assert_eq!(r["usados"]["7"], 101);
        // Recibir otra vez el mismo bloque no devuelve números ya usados
        guardar_bloques(&c, &[json!({ "id": 7, "prefijo": "E32", "desde": 101, "hasta": 103 }),
                               json!({ "id": 3, "prefijo": "E31", "desde": 41, "hasta": 65 })]).unwrap();
        assert_eq!(tomar_encf(&c, "E32").unwrap().0, "E320000000102");
        assert_eq!(tomar_encf(&c, "E32").unwrap().0, "E320000000103");
        assert!(tomar_encf(&c, "E32").is_err(), "agotado: hay que conectarse");
        // Un bloque nuevo sigue después
        guardar_bloques(&c, &[json!({ "id": 7, "prefijo": "E32", "desde": 101, "hasta": 103 }),
                               json!({ "id": 9, "prefijo": "E32", "desde": 250, "hasta": 349 }),
                               json!({ "id": 3, "prefijo": "E31", "desde": 41, "hasta": 65 })]).unwrap();
        assert_eq!(tomar_encf(&c, "E32").unwrap().0, "E320000000250");
    }

    #[test]
    fn un_bloque_devuelto_por_el_administrador_ya_no_se_usa() {
        let c = base();
        guardar_bloques(&c, &[json!({ "id": 5, "prefijo": "E32", "desde": 1, "hasta": 100 })]).unwrap();
        tomar_encf(&c, "E32").unwrap();
        guardar_bloques(&c, &[]).unwrap(); // el servidor ya no lo tiene activo
        assert!(tomar_encf(&c, "E32").is_err());
        assert!(guardar_bloques(&c, &[json!({ "id": 6, "prefijo": "E45", "desde": 1, "hasta": 10 })]).is_err(), "solo E31 y E32");
    }

    fn copia_venta() -> Value {
        json!({
            "fecha": "2026-12-21T08:00:00-04:00",
            "empresa": { "rnc_sistema": "130000001", "nombre_sistema": "Gráfica Prueba SRL", "nombre_comercial_sistema": "",
                         "direccion_sistema": "Calle 1", "numero_sistema": "", "email_sistema": "", "sucursal_sistema": "", "ecf_secuencia_vence": "" },
            "productos": [
                { "id": 1, "nombre": "Tarjetas", "precio": 950.0, "itebis": 18.0, "unidad": "43", "dec": false, "servicio": false, "minimo": 0.0 },
                { "id": 2, "nombre": "Lona", "precio": 300.0, "itebis": 18.0, "unidad": "19", "dec": true, "servicio": false, "minimo": 2.0 }
            ],
            "clientes": [{ "id": 9, "nombre": "Cliente SRL", "rnc": "131000002", "telefono": "", "email": "", "direccion": "" }],
            "cobros": ["efectivo", "tarjeta", "transferencia"],
            "qr": { "timbre": "https://ecf.dgii.gov.do/testecf/ConsultaTimbre", "timbre_fc": "https://fc.dgii.gov.do/testecf/ConsultaTimbreFC" }
        })
    }

    fn firma_falsa(xml: &str) -> Result<(String, String), String> {
        Ok((xml.replace("</ECF>", "<Signature>prueba</Signature></ECF>"), "Ab1+Cd".to_string()))
    }

    #[test]
    fn la_venta_usa_precios_de_la_copia_y_el_siguiente_e_ncf() {
        let c = base();
        asegurar_llaves(&c).unwrap();
        guardar_bloques(&c, &[json!({ "id": 1, "prefijo": "E32", "desde": 51, "hasta": 150 }),
                               json!({ "id": 2, "prefijo": "E31", "desde": 11, "hasta": 35, "vence": "2027-12-31" })]).unwrap();
        let copia = copia_venta();
        // Consumo: la pantalla manda id, cantidad y descuento; el precio sale de la copia. La lona cobra su mínimo (2).
        let pedido = json!({ "lineas": [{ "id": 1, "cantidad": 2, "descuento": 0, "precio": 1 }, { "id": 2, "cantidad": 1.5 }],
                             "cobro": "efectivo", "recibido": 3000, "usuario": "Caja" });
        let r = emitir_nucleo(&c, &copia, &pedido, "2026-12-21", "21-12-2026 10:00:00", &mut firma_falsa).unwrap();
        assert_eq!(r["encf"], "E320000000051");
        assert_eq!(r["lineas"][0]["precio"], 950.0);
        assert_eq!(r["lineas"][1]["cantidad"], 2.0);
        assert_eq!(r["totales"]["total"], 2950.0); // (1900 + 600) × 1.18
        assert_eq!(r["devuelta"], 50.0);
        assert_eq!(r["qr"], "https://fc.dgii.gov.do/testecf/ConsultaTimbreFC?RncEmisor=130000001&ENCF=E320000000051&MontoTotal=2950.00&CodigoSeguridad=Ab1%2BCd");
        assert_eq!(ventas_pendientes(&c), 1);
        // La venta guardada no queda legible
        let sobre: Vec<u8> = c.query_row("SELECT sobre FROM venta", [], |x| x.get(0)).unwrap();
        assert!(!String::from_utf8_lossy(&sobre).contains("Tarjetas"));
        // Con RNC del cliente es crédito fiscal (E31) con el vencimiento del bloque
        let pedido = json!({ "cliente": { "id": 9 }, "lineas": [{ "id": 1, "cantidad": 1 }], "cobro": "tarjeta" });
        let r = emitir_nucleo(&c, &copia, &pedido, "2026-12-21", "21-12-2026 10:05:00", &mut firma_falsa).unwrap();
        assert_eq!(r["encf"], "E310000000011");
        assert_eq!(r["vence"], "2027-12-31");
        assert!(r["qr"].as_str().unwrap().starts_with("https://ecf.dgii.gov.do/testecf/ConsultaTimbre?RncEmisor=130000001&RncComprador=131000002&ENCF=E310000000011&FechaEmision=21-12-2026&MontoTotal=1121.00&FechaFirma=21-12-2026%2010%3A05%3A00"));
    }

    #[test]
    fn un_error_en_la_venta_no_gasta_e_ncf() {
        let c = base();
        asegurar_llaves(&c).unwrap();
        guardar_bloques(&c, &[json!({ "id": 1, "prefijo": "E32", "desde": 1, "hasta": 100 })]).unwrap();
        let copia = copia_venta();
        // Unidades enteras: 1.5 tarjetas no
        assert!(emitir_nucleo(&c, &copia, &json!({ "lineas": [{ "id": 1, "cantidad": 1.5 }], "cobro": "efectivo" }), "2026-12-21", "21-12-2026 10:00:00", &mut firma_falsa).is_err());
        // Cobro a crédito no
        assert!(emitir_nucleo(&c, &copia, &json!({ "lineas": [{ "id": 1, "cantidad": 1 }], "cobro": "credito" }), "2026-12-21", "21-12-2026 10:00:00", &mut firma_falsa).is_err());
        // Producto que no está en la copia no
        assert!(emitir_nucleo(&c, &copia, &json!({ "lineas": [{ "id": 77, "cantidad": 1 }], "cobro": "efectivo" }), "2026-12-21", "21-12-2026 10:00:00", &mut firma_falsa).is_err());
        // E31 sin bloque: no hay números
        assert!(emitir_nucleo(&c, &copia, &json!({ "cliente": { "id": 9 }, "lineas": [{ "id": 1, "cantidad": 1 }], "cobro": "efectivo" }), "2026-12-21", "21-12-2026 10:00:00", &mut firma_falsa).unwrap_err().contains("No quedan e-NCF E31"));
        // Ninguno gastó número: la siguiente buena sale con el 1
        let r = emitir_nucleo(&c, &copia, &json!({ "lineas": [{ "id": 1, "cantidad": 1 }], "cobro": "efectivo" }), "2026-12-21", "21-12-2026 10:00:00", &mut firma_falsa).unwrap();
        assert_eq!(r["encf"], "E320000000001");
    }

    #[test]
    fn las_ventas_se_abren_para_subir_y_las_registradas_no_se_mandan_otra_vez() {
        let c = base();
        let rescate = asegurar_llaves(&c).unwrap().unwrap();
        let priv_ = abrir_rescate(&c, &rescate).unwrap();
        guardar_bloques(&c, &[json!({ "id": 1, "prefijo": "E32", "desde": 1, "hasta": 100 })]).unwrap();
        let copia = copia_venta();
        for _ in 0..2 {
            emitir_nucleo(&c, &copia, &json!({ "lineas": [{ "id": 1, "cantidad": 1 }], "cobro": "efectivo", "usuario": "Ana" }), "2026-12-21", "21-12-2026 10:00:00", &mut firma_falsa).unwrap();
        }
        let v = ventas_por_subir(&c, &priv_, 20).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0]["encf"], "E320000000001");
        assert!(v[0]["xml_firmado"].as_str().unwrap().contains("<Signature>"), "lleva lo firmado");
        assert_eq!(v[0]["lineas"][0]["id"], 1);
        assert_eq!(v[0]["usuario"], "Ana");
        assert!(v[0].get("empresa").is_none(), "sin los datos de la empresa");
        assert!(ventas_por_subir(&c, &[9u8; 32], 20).is_err(), "otra llave no las abre");
        assert_eq!(marcar_subidas(&c, &["E320000000001".to_string()]).unwrap(), 1);
        let v = ventas_por_subir(&c, &priv_, 20).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0]["encf"], "E320000000002");
        assert_eq!(estado_base(&c)["pendientes"], 1);
    }

    #[test]
    fn una_pc_retirada_borra_su_copia_solo_sin_ventas_pendientes() {
        let ruta = std::env::temp_dir().join(format!("nido-retiro-{}.db", std::process::id()));
        let c = abrir_base(&ruta).unwrap();
        asegurar_llaves(&c).unwrap();
        guardar_bloques(&c, &[json!({ "id": 1, "prefijo": "E32", "desde": 1, "hasta": 100 })]).unwrap();
        emitir_nucleo(&c, &copia_venta(), &json!({ "lineas": [{ "id": 1, "cantidad": 1 }], "cobro": "efectivo" }), "2026-12-21", "21-12-2026 10:00:00", &mut firma_falsa).unwrap();
        assert_eq!(retirar_copia(&ruta).unwrap(), (false, 1), "con una venta sin subir no se borra");
        marcar_subidas(&c, &["E320000000001".to_string()]).unwrap();
        drop(c);
        assert_eq!(retirar_copia(&ruta).unwrap(), (true, 0));
        assert!(!ruta.exists());
        assert_eq!(retirar_copia(&ruta).unwrap(), (false, 0), "ya no hay copia");
    }

    #[test]
    fn horas_sin_conexion_desde_la_copia() {
        let ahora = chrono::DateTime::parse_from_rfc3339("2026-12-24T09:00:00-04:00").unwrap();
        assert_eq!(horas_sin_conexion(&copia_venta(), ahora), Some(73));
        assert!(qr_svg("https://ejemplo.do").starts_with("<?xml") || qr_svg("https://ejemplo.do").contains("<svg"));
    }
    // F9-08: misma huella que el servidor (offline_pin_huella en sistema/offline-helper.php, mismo vector)
    const SAL: &str = "00112233445566778899aabbccddeeff";
    const HUELLA_482915: &str = "f9b42b8f13bdd376be45ffd3d89a6449f121a8ebd055d4bce84f25a68e1415ce";

    fn copia_usuarios() -> Value {
        json!({ "usuarios": [{ "id": 7, "nombre": "Ana Pérez", "sal": SAL, "iter": 1000, "huella": HUELLA_482915 }] })
    }

    #[test]
    fn la_huella_del_pin_de_venta_es_igual_a_la_del_servidor() {
        assert_eq!(huella_pin_venta("482915", SAL, 1000).as_deref(), Some(HUELLA_482915));
        assert_eq!(huella_pin_venta("482915", "xyz", 1000), None);
        assert_eq!(usuarios_publicos(&copia_usuarios()).unwrap(), vec![json!({ "id": 7, "nombre": "Ana Pérez" })], "a la pantalla no van huellas");
        assert_eq!(usuarios_publicos(&copia_venta()), None, "copia de antes del PIN de venta");
    }

    #[test]
    fn pin_de_venta_cinco_fallos_espera_y_aviso() {
        let c = base();
        let cu = copia_usuarios();
        assert_eq!(entrar_usuario(&c, &cu, 7, "482915", 1000, "2026-12-21").unwrap()["nombre"], "Ana Pérez");
        assert!(entrar_usuario(&c, &cu, 8, "482915", 1000, "2026-12-21").is_err(), "usuario que no está en la copia");
        for i in 1..=4 {
            let e = entrar_usuario(&c, &cu, 7, "111111", 1000, "2026-12-21").unwrap_err();
            assert!(e.contains("PIN incorrecto"), "{i}: {e}");
        }
        assert_eq!(pin_fallos(&c), json!([]), "4 fallos todavía no se avisan");
        let e = entrar_usuario(&c, &cu, 7, "111111", 1000, "2026-12-21").unwrap_err();
        assert!(e.contains("espera 5 minutos"), "{e}");
        let e = entrar_usuario(&c, &cu, 7, "482915", 1200, "2026-12-21").unwrap_err();
        assert!(e.contains("Espera 2 minuto"), "durante la espera ni el PIN bueno entra: {e}");
        assert_eq!(pin_fallos(&c), json!([{ "id": 7, "nombre": "Ana Pérez", "veces": 5, "fecha": "2026-12-21" }]));
        // otro fallo después de la espera: 10 minutos
        let e = entrar_usuario(&c, &cu, 7, "111111", 1301, "2026-12-21").unwrap_err();
        assert!(e.contains("espera 10 minutos"), "{e}");
        assert_eq!(pin_fallos(&c)[0]["veces"], 6);
        assert!(entrar_usuario(&c, &cu, 7, "482915", 1301 + 600, "2026-12-21").is_ok(), "pasada la espera, el PIN bueno entra");
        assert!(entrar_usuario(&c, &cu, 7, "111111", 2000, "2026-12-21").unwrap_err().contains("Te quedan 4"), "y vuelve a contar desde cero");
    }
    // F9-06: cortes a medias
    #[test]
    fn si_la_firma_falla_el_numero_se_devuelve_y_lo_usa_la_siguiente_venta() {
        let c = base();
        asegurar_llaves(&c).unwrap();
        guardar_bloques(&c, &[json!({ "id": 1, "prefijo": "E32", "desde": 51, "hasta": 150 })]).unwrap();
        let copia = copia_venta();
        let pedido = json!({ "lineas": [{ "id": 1, "cantidad": 1 }], "cobro": "efectivo" });
        let e = emitir_nucleo(&c, &copia, &pedido, "2026-12-21", "21-12-2026 10:00:00", &mut |_: &str| Err("El certificado no abrió".to_string())).unwrap_err();
        assert_eq!(e, "El certificado no abrió");
        assert_eq!(resumen_bloques(&c).unwrap()["tengo"]["E32"]["restantes"], 100, "el número volvió al bloque");
        assert!(perdidos(&c, i64::MAX).is_empty(), "nada que anular");
        let r = emitir_nucleo(&c, &copia, &pedido, "2026-12-21", "21-12-2026 10:01:00", &mut firma_falsa).unwrap();
        assert_eq!(r["encf"], "E320000000051", "la siguiente venta usa el mismo número");
        assert!(perdidos(&c, i64::MAX).is_empty(), "con su venta guardada no está perdido");
    }

    #[test]
    fn si_se_corta_despues_de_tomar_el_numero_se_informa_para_anular() {
        let c = base();
        asegurar_llaves(&c).unwrap();
        guardar_bloques(&c, &[json!({ "id": 1, "prefijo": "E32", "desde": 51, "hasta": 150 })]).unwrap();
        // Se fue la luz justo después de tomar el número: queda anotado como tomado, sin venta
        let (encf, _) = tomar_encf(&c, "E32").unwrap();
        let ahora = chrono::Utc::now().timestamp();
        assert!(perdidos(&c, ahora).is_empty(), "los primeros 2 minutos puede estar firmándose");
        assert_eq!(perdidos(&c, ahora + 121), vec![json!({ "encf": encf })]);
        // Al volver: la siguiente venta sigue con el próximo número (no repite el perdido)
        let r = emitir_nucleo(&c, &copia_venta(), &json!({ "lineas": [{ "id": 1, "cantidad": 1 }], "cobro": "efectivo" }), "2026-12-21", "21-12-2026 10:01:00", &mut firma_falsa).unwrap();
        assert_eq!(r["encf"], "E320000000052");
        // Si después falla otra, ya no se puede devolver la 51: queda para anular y la 52 tiene su venta
        assert_eq!(perdidos(&c, ahora + 121), vec![json!({ "encf": "E320000000051" })]);
        assert!(!devolver_encf(&c, "E320000000051"), "detrás ya hay otra venta");
        perdidos_recibidos(&c, &["E320000000051".to_string()]).unwrap();
        assert!(perdidos(&c, ahora + 121).is_empty(), "el servidor ya lo tiene: no se manda más");
    }
}
