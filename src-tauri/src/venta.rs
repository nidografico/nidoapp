// F9-04 (21-dic-2026): arma el e-CF de una venta sin internet (E31 crédito fiscal y E32 consumo).
// Es una copia, para esos dos tipos, de factura_ecf_xml_generar() del servidor (app/sistema/ecf-xml-helper.php) y de
// ventas_calcular_linea_detalle() / ventas_round_money() (app/sistema/ventas-print-helper.php). Debe salir EXACTAMENTE igual:
// las pruebas comparan byte por byte con vectores/venta.json, que genera el PHP (tests/vectores-offline/generar.php).
// Si cambia el XML del servidor, hay que regenerar los vectores y ajustar aquí.
//
// Alcance (decisiones de Erick, F9-01 y F9-04): E31 y E32; precio de la copia con descuento por línea en %; cobro en
// efectivo, tarjeta o transferencia (todos «contado», TipoPago 1); sin propina, retenciones ni notas.
use serde_json::Value;

/// Totales de la venta (los mismos que van en el XML).
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Totales {
    pub gravado: f64,
    pub g18: f64,
    pub g16: f64,
    pub g0: f64,
    pub exento: f64,
    pub itbis: f64,
    pub itbis18: f64,
    pub itbis16: f64,
    pub total: f64,
}

struct Linea {
    nombre: String,
    cantidad: f64,
    precio: f64,
    descuento_pct: f64,
    descuento_val: f64,
    monto: f64,
    ind: u8,
    servicio: bool,
    unidad: String,
}

/// ventas_round_money: redondeo por el 3.er decimal (4.325 → 4.33), sin errores de punto flotante.
pub(crate) fn redondear(n: f64) -> f64 {
    if !n.is_finite() {
        return 0.0;
    }
    let neg = n < 0.0;
    let n = n.abs();
    let escalado = (n * 1000.0 + 1e-9).floor() as i64;
    let mut centavos = (n * 100.0 + 1e-9).floor() as i64;
    if escalado - centavos * 10 >= 5 {
        centavos += 1;
    }
    let out = centavos as f64 / 100.0;
    if neg {
        -out
    } else {
        out
    }
}

/// number_format de PHP con `d` decimales (mitad hacia arriba, con pre-redondeo para 1.005 → 1.01).
fn fijo(n: f64, d: i32) -> String {
    let m = 10f64.powi(d);
    let x = ((n * m * 1e6).round() / 1e6).round() / m;
    format!("{:.*}", d as usize, x)
}

fn dinero(n: f64) -> String {
    fijo(n, 2)
}

/// factura_ecf_xml_qty: entero si lo es; si no, hasta 2 decimales.
fn cantidad(n: f64) -> String {
    if (n - n.round()).abs() < 0.00001 {
        return format!("{}", n.round() as i64);
    }
    fijo(n, 2).trim_end_matches('0').trim_end_matches('.').to_string()
}

/// factura_ecf_xml_price: 2 decimales, o hasta 4 si el precio los tiene.
fn precio(n: f64) -> String {
    let p4 = fijo(n, 4);
    let p2 = fijo(n, 2);
    if p4.parse::<f64>().ok() == p2.parse::<f64>().ok() {
        p2
    } else {
        p4.trim_end_matches('0').to_string()
    }
}

/// trim de PHP (espacios, tabulador, saltos, \0 y \x0B).
fn recortar(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\0' | '\x0B'))
}

fn corto(s: &str, n: usize) -> String {
    recortar(s).chars().take(n).collect::<String>()
}

/// Texto de un nodo como lo escribe DOMDocument::saveXML.
fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '\r' => o.push_str("&#13;"),
            _ => o.push(c),
        }
    }
    o
}

fn solo_digitos(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

/// factura_ecf_telefono_dgii: xxx-xxx-xxxx o vacío.
fn telefono(s: &str) -> String {
    let mut d = solo_digitos(s);
    if d.len() == 11 && d.starts_with('1') {
        d.remove(0);
    }
    if d.len() == 10 {
        format!("{}-{}-{}", &d[0..3], &d[3..6], &d[6..])
    } else {
        String::new()
    }
}

/// Correo razonable (el servidor usa FILTER_VALIDATE_EMAIL) y de 80 caracteres o menos.
fn correo_valido(s: &str) -> bool {
    let s = recortar(s);
    if s.is_empty() || s.chars().count() > 80 || s.chars().any(|c| c.is_whitespace() || c == ',' || c == ';') {
        return false;
    }
    let Some((local, dominio)) = s.split_once('@') else { return false };
    !local.is_empty()
        && !dominio.contains('@')
        && dominio.contains('.')
        && !dominio.starts_with('.')
        && !dominio.ends_with('.')
        && !dominio.contains("..")
        && !local.starts_with('.')
        && !local.ends_with('.')
}

/// YYYY-MM-DD → DD-MM-YYYY (formato de fechas de la DGII).
fn fecha_dgii(f: &str) -> Result<String, String> {
    let f = recortar(f);
    let p: Vec<&str> = f.get(0..10).unwrap_or("").split('-').collect();
    if p.len() != 3 || p[0].len() != 4 || p[1].len() != 2 || p[2].len() != 2 || !p.iter().all(|x| x.chars().all(|c| c.is_ascii_digit())) {
        return Err(format!("Fecha no válida: {f}"));
    }
    Ok(format!("{}-{}-{}", p[2], p[1], p[0]))
}

/// es_linea_envio_factura: el envío se cobra sin ITBIS.
fn es_envio(nombre: &str) -> bool {
    let n: String = recortar(nombre)
        .to_lowercase()
        .chars()
        .map(|c| match c {
            'á' => 'a',
            'é' => 'e',
            'í' => 'i',
            'ó' => 'o',
            'ú' => 'u',
            'ñ' => 'n',
            _ => c,
        })
        .collect();
    !n.is_empty() && ["envio", "shipping", "delivery", "entrega", "costo de envio", "costo envio", "gastos de envio", "flete"].iter().any(|p| n.contains(p))
}

fn indicador(itbis: f64) -> u8 {
    if itbis >= 17.5 {
        1
    } else if itbis >= 15.5 {
        2
    } else if itbis > 0.0 {
        3
    } else {
        4
    }
}

fn texto<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(|x| x.as_str()).unwrap_or("")
}

fn numero(v: &Value, k: &str) -> f64 {
    v.get(k).and_then(|x| x.as_f64().or_else(|| x.as_str().and_then(|s| s.trim().parse().ok()))).unwrap_or(0.0)
}

fn lineas(venta: &Value) -> Result<Vec<Linea>, String> {
    let lista = venta.get("lineas").and_then(|v| v.as_array()).ok_or("La venta no tiene productos")?;
    let mut out = Vec::new();
    for l in lista {
        let cant = numero(l, "cantidad");
        let precio_u = numero(l, "precio");
        let desc_pct = numero(l, "descuento").clamp(0.0, 100.0);
        let mut itbis = numero(l, "itebis").clamp(0.0, 100.0);
        let nombre = texto(l, "nombre").to_string();
        if cant <= 0.0 {
            return Err(format!("La cantidad de «{}» debe ser mayor que cero.", recortar(&nombre)));
        }
        if precio_u < 0.0 {
            return Err(format!("El precio de «{}» no es válido.", recortar(&nombre)));
        }
        // ventas_calcular_linea_detalle: precio base, descuento y luego el impuesto (aquí solo cuentan base y descuento)
        let bruto_raw = cant * precio_u;
        let desc_raw = bruto_raw * (desc_pct / 100.0);
        let sub_bruto = redondear(bruto_raw);
        let desc_val = redondear(desc_raw);
        let mut ind = indicador(itbis);
        if es_envio(&nombre) {
            ind = 4;
            itbis = 0.0;
        }
        if itbis > 0.0001 && (itbis - 18.0).abs() > 0.01 && (itbis - 16.0).abs() > 0.01 {
            return Err(format!("El ITBIS de «{}» ({itbis}%): la DGII solo admite 18%, 16% o exento.", recortar(&nombre)));
        }
        let unidad = {
            let u: String = texto(l, "unidad").chars().filter(|c| c.is_ascii_alphanumeric()).collect();
            let u = if u.is_empty() { "43".to_string() } else { u };
            let dos: String = u.chars().rev().take(2).collect::<Vec<_>>().into_iter().rev().collect();
            format!("{dos:0>2}")
        };
        out.push(Linea {
            nombre,
            cantidad: cant,
            precio: precio_u,
            descuento_pct: desc_pct,
            descuento_val: desc_val,
            monto: redondear(sub_bruto - desc_val),
            ind,
            servicio: l.get("servicio").and_then(|v| v.as_bool()).unwrap_or(false),
            unidad,
        });
    }
    if out.is_empty() {
        return Err("Agrega al menos un producto o servicio.".into());
    }
    Ok(out)
}

/// Totales de las líneas (MontoGravado por tasa, ITBIS = gravado × tasa, total).
fn totales(ls: &[Linea]) -> Totales {
    let (mut g18, mut g16, mut g0, mut exento) = (0.0, 0.0, 0.0, 0.0);
    for l in ls {
        match l.ind {
            1 => g18 += l.monto,
            2 => g16 += l.monto,
            3 => g0 += l.monto,
            _ => exento += l.monto,
        }
    }
    let (g18, g16, g0, exento) = (redondear(g18), redondear(g16), redondear(g0), redondear(exento));
    let gravado = g18 + g16 + g0;
    let itbis18 = redondear(g18 * 0.18);
    let itbis16 = redondear(g16 * 0.16);
    let itbis = itbis18 + itbis16;
    Totales { gravado, g18, g16, g0, exento, itbis, itbis18, itbis16, total: redondear(gravado + exento + itbis) }
}

/// Lo que el servidor exige antes de generar el XML (factura_ecf_xml_validar), para E31 y E32.
fn validar(empresa: &Value, venta: &Value, tipo: &str, total: f64) -> Result<(), String> {
    let mut err: Vec<String> = Vec::new();
    if !matches!(solo_digitos(texto(empresa, "rnc_sistema")).len(), 9 | 11) {
        err.push("el RNC de la empresa (9 u 11 dígitos) en Configuración".into());
    }
    if recortar(texto(empresa, "nombre_sistema")).is_empty() {
        err.push("la razón social de la empresa en Configuración".into());
    }
    if recortar(texto(empresa, "direccion_sistema")).is_empty() {
        err.push("la dirección de la empresa en Configuración".into());
    }
    if tipo == "31" {
        let vence = recortar(texto(venta, "vence"));
        let emision = recortar(texto(venta, "fecha"));
        if fecha_dgii(vence).is_err() {
            err.push("la fecha de vencimiento de la secuencia e-NCF (la da la DGII al autorizar la secuencia)".into());
        } else if vence.get(0..10) < emision.get(0..10) {
            err.push(format!("la secuencia e-NCF venció el {}: solicita una nueva a la DGII", fecha_dgii(vence).unwrap_or_default().replace('-', "/")));
        }
    }
    let c = venta.get("cliente").cloned().unwrap_or(Value::Null);
    let rnc = solo_digitos(texto(&c, "rnc"));
    let nombre = recortar(texto(&c, "nombre"));
    if tipo == "31" && !matches!(rnc.len(), 9 | 11) {
        err.push("el RNC o cédula del cliente (obligatorio en este comprobante)".into());
    } else if !rnc.is_empty() && !matches!(rnc.len(), 9 | 11) {
        err.push("el RNC o cédula del cliente: debe tener 9 u 11 dígitos".into());
    }
    if tipo == "31" && nombre.is_empty() {
        err.push("el nombre o razón social del cliente".into());
    }
    if tipo == "32" && total >= 250000.0 && (rnc.is_empty() || nombre.is_empty()) {
        err.push("el RNC/cédula y el nombre del cliente: el consumo es de RD$250,000 o más".into());
    }
    if err.is_empty() {
        Ok(())
    } else {
        Err(format!("Antes de emitir corrige: {}", err.join(" · ")))
    }
}

fn nodo(x: &mut String, nombre: &str, valor: &str) {
    x.push('<');
    x.push_str(nombre);
    x.push('>');
    x.push_str(&esc(recortar(valor)));
    x.push_str("</");
    x.push_str(nombre);
    x.push('>');
}

/// factura_ecf_xml_append_si: no escribe vacíos, «N/A» ni «null».
fn nodo_si(x: &mut String, nombre: &str, valor: &str) {
    let v = recortar(valor);
    if v.is_empty() || v.eq_ignore_ascii_case("n/a") || v.eq_ignore_ascii_case("null") {
        return;
    }
    nodo(x, nombre, v);
}

fn dinero_si(x: &mut String, nombre: &str, valor: f64) {
    if valor.abs() >= 0.0001 {
        nodo(x, nombre, &dinero(valor));
    }
}

/// Arma el e-CF sin firmar. `fecha_hora_firma`: DD-MM-YYYY HH:MM:SS (la misma que se firma).
pub(crate) fn armar(empresa: &Value, venta: &Value, fecha_hora_firma: &str) -> Result<(String, Totales), String> {
    let encf = recortar(texto(venta, "encf")).to_uppercase();
    let tipo = match encf.get(0..3) {
        Some("E31") => "31",
        Some("E32") => "32",
        _ => return Err("Sin conexión solo se emiten E31 (crédito fiscal) y E32 (consumo).".into()),
    };
    if encf.len() != 13 || !encf[3..].chars().all(|c| c.is_ascii_digit()) {
        return Err(format!("e-NCF no válido: {encf}"));
    }
    let ls = lineas(venta)?;
    let t = totales(&ls);
    validar(empresa, venta, tipo, t.total)?;
    let fecha = fecha_dgii(texto(venta, "fecha"))?;

    let mut x = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ECF><Encabezado>");
    nodo(&mut x, "Version", "1.0");
    // IdDoc
    x.push_str("<IdDoc>");
    nodo(&mut x, "TipoeCF", tipo);
    nodo(&mut x, "eNCF", &encf);
    if tipo == "31" {
        nodo(&mut x, "FechaVencimientoSecuencia", &fecha_dgii(texto(venta, "vence"))?);
    }
    if t.gravado > 0.0001 {
        nodo(&mut x, "IndicadorMontoGravado", "0");
    }
    nodo(&mut x, "TipoIngresos", "01");
    nodo(&mut x, "TipoPago", "1");
    x.push_str("</IdDoc>");
    // Emisor
    x.push_str("<Emisor>");
    nodo(&mut x, "RNCEmisor", &solo_digitos(texto(empresa, "rnc_sistema")));
    let razon = corto(texto(empresa, "nombre_sistema"), 150);
    nodo(&mut x, "RazonSocialEmisor", &razon);
    let comercial = corto(texto(empresa, "nombre_comercial_sistema"), 150);
    nodo(&mut x, "NombreComercial", if comercial.is_empty() { &razon } else { &comercial });
    nodo_si(&mut x, "Sucursal", &corto(texto(empresa, "sucursal_sistema"), 20));
    nodo(&mut x, "DireccionEmisor", &corto(texto(empresa, "direccion_sistema"), 100));
    let tel = telefono(texto(empresa, "numero_sistema"));
    if !tel.is_empty() {
        x.push_str("<TablaTelefonoEmisor>");
        nodo(&mut x, "TelefonoEmisor", &tel);
        x.push_str("</TablaTelefonoEmisor>");
    }
    let correo = recortar(texto(empresa, "email_sistema"));
    if correo_valido(correo) {
        nodo(&mut x, "CorreoEmisor", correo);
    }
    nodo(&mut x, "FechaEmision", &fecha);
    x.push_str("</Emisor>");
    // Comprador
    let c = venta.get("cliente").cloned().unwrap_or(Value::Null);
    let mut comp = String::new();
    let rnc = solo_digitos(texto(&c, "rnc"));
    let mut nombre = corto(texto(&c, "nombre"), 150);
    let generico = {
        let n = nombre.to_lowercase();
        let n = n.strip_prefix("cliente").map(|r| r.trim_start()).unwrap_or(&n).to_string();
        n == "generico" || n == "genérico"
    };
    if generico {
        nombre.clear();
    }
    if !rnc.is_empty() {
        nodo(&mut comp, "RNCComprador", &rnc);
    }
    if nombre.is_empty() && tipo == "32" && comp.is_empty() {
        nombre = "CONSUMIDOR FINAL".into(); // el área Comprador es obligatoria en E32
    }
    nodo_si(&mut comp, "RazonSocialComprador", &nombre);
    nodo_si(&mut comp, "ContactoComprador", &corto(texto(&c, "telefono"), 80));
    let correo_c = recortar(texto(&c, "email"));
    if correo_valido(correo_c) {
        nodo(&mut comp, "CorreoComprador", correo_c);
    }
    nodo_si(&mut comp, "DireccionComprador", &corto(texto(&c, "direccion"), 100));
    if !comp.is_empty() {
        x.push_str("<Comprador>");
        x.push_str(&comp);
        x.push_str("</Comprador>");
    }
    // Totales
    x.push_str("<Totales>");
    dinero_si(&mut x, "MontoGravadoTotal", t.gravado);
    dinero_si(&mut x, "MontoGravadoI1", t.g18);
    dinero_si(&mut x, "MontoGravadoI2", t.g16);
    dinero_si(&mut x, "MontoGravadoI3", t.g0);
    dinero_si(&mut x, "MontoExento", t.exento);
    if t.g18 > 0.0001 {
        nodo(&mut x, "ITBIS1", "18");
    }
    if t.g16 > 0.0001 {
        nodo(&mut x, "ITBIS2", "16");
    }
    if t.g0 > 0.0001 {
        nodo(&mut x, "ITBIS3", "0");
    }
    if t.gravado > 0.0001 {
        nodo(&mut x, "TotalITBIS", &dinero(t.itbis));
    }
    if t.g18 > 0.0001 {
        nodo(&mut x, "TotalITBIS1", &dinero(t.itbis18));
    }
    if t.g16 > 0.0001 {
        nodo(&mut x, "TotalITBIS2", &dinero(t.itbis16));
    }
    if t.g0 > 0.0001 {
        nodo(&mut x, "TotalITBIS3", "0.00");
    }
    nodo(&mut x, "MontoTotal", &dinero(t.total));
    x.push_str("</Totales></Encabezado><DetallesItems>");
    for (i, l) in ls.iter().enumerate() {
        x.push_str("<Item>");
        nodo(&mut x, "NumeroLinea", &(i + 1).to_string());
        nodo(&mut x, "IndicadorFacturacion", &l.ind.to_string());
        let n = corto(&l.nombre, 80);
        nodo(&mut x, "NombreItem", if n.is_empty() { "Item" } else { &n });
        nodo(&mut x, "IndicadorBienoServicio", if l.servicio { "2" } else { "1" });
        nodo(&mut x, "CantidadItem", &cantidad(l.cantidad));
        nodo(&mut x, "UnidadMedida", &l.unidad);
        nodo(&mut x, "PrecioUnitarioItem", &precio(l.precio));
        if l.descuento_val > 0.0001 {
            nodo(&mut x, "DescuentoMonto", &dinero(l.descuento_val));
            x.push_str("<TablaSubDescuento><SubDescuento>");
            nodo(&mut x, "TipoSubDescuento", "%");
            nodo(&mut x, "SubDescuentoPorcentaje", &dinero(l.descuento_pct));
            nodo(&mut x, "MontoSubDescuento", &dinero(l.descuento_val));
            x.push_str("</SubDescuento></TablaSubDescuento>");
        }
        nodo(&mut x, "MontoItem", &dinero(l.monto));
        x.push_str("</Item>");
    }
    x.push_str("</DetallesItems>");
    nodo(&mut x, "FechaHoraFirma", fecha_hora_firma);
    x.push_str("</ECF>\n");
    Ok((x, t))
}

#[cfg(test)]
mod pruebas {
    use super::*;

    const VECTORES: &str = include_str!("../vectores/venta.json");

    #[test]
    fn sale_igual_que_el_servidor() {
        let v: Value = serde_json::from_str(VECTORES).unwrap();
        let casos = v.as_array().unwrap();
        assert!(casos.len() >= 6);
        for c in casos {
            let nombre = c["nombre"].as_str().unwrap();
            let (xml, _) = armar(&c["empresa"], &c["venta"], c["fecha_hora_firma"].as_str().unwrap()).unwrap_or_else(|e| panic!("{nombre}: {e}"));
            assert_eq!(xml, c["xml"].as_str().unwrap(), "vector {nombre}");
        }
    }

    #[test]
    fn redondeo_como_el_servidor() {
        assert_eq!(redondear(4.323), 4.32);
        assert_eq!(redondear(4.256), 4.26);
        assert_eq!(redondear(4.325), 4.33);
        assert_eq!(redondear(499.9995), 500.0);
        assert_eq!(dinero(1.005), "1.01");
        assert_eq!(precio(333.333), "333.333");
        assert_eq!(precio(3.5), "3.50");
        assert_eq!(cantidad(1.5), "1.5");
        assert_eq!(cantidad(2.0), "2");
    }

    #[test]
    fn rechaza_lo_que_la_dgii_no_acepta() {
        let v: Value = serde_json::from_str(VECTORES).unwrap();
        let e31 = v.as_array().unwrap().iter().find(|c| c["nombre"] == "e31-credito-fiscal").unwrap();
        let mut venta = e31["venta"].clone();
        venta["cliente"]["rnc"] = Value::from("");
        assert!(armar(&e31["empresa"], &venta, "21-12-2026 10:30:00").unwrap_err().contains("RNC o cédula del cliente"));
        let mut venta = e31["venta"].clone();
        venta["vence"] = Value::from("2026-01-01");
        assert!(armar(&e31["empresa"], &venta, "21-12-2026 10:30:00").unwrap_err().contains("venció"));
        let mut venta = e31["venta"].clone();
        venta["lineas"][0]["itebis"] = Value::from(10);
        assert!(armar(&e31["empresa"], &venta, "21-12-2026 10:30:00").unwrap_err().contains("18%, 16% o exento"));
        let mut venta = e31["venta"].clone();
        venta["encf"] = Value::from("E450000000001");
        assert!(armar(&e31["empresa"], &venta, "21-12-2026 10:30:00").is_err());
    }
}
