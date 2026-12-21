//! Datos públicos del certificado (para mostrarlos en la app): nombre del titular y vencimiento.

use x509_cert::der::Decode;
use x509_cert::Certificate;

/// CN del titular («Nombre Apellido» o razón social); si no tiene CN, el sujeto completo.
pub fn sujeto_cn(der: &[u8]) -> Option<String> {
    let c = Certificate::from_der(der).ok()?;
    let sujeto = c.tbs_certificate.subject;
    let cn_oid = x509_cert::der::asn1::ObjectIdentifier::new_unwrap("2.5.4.3");
    for rdn in sujeto.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid == cn_oid {
                if let Ok(s) = atv.value.decode_as::<x509_cert::der::asn1::Utf8StringRef>() {
                    return Some(s.as_str().to_string());
                }
                if let Ok(s) = atv.value.decode_as::<x509_cert::der::asn1::PrintableStringRef>() {
                    return Some(s.as_str().to_string());
                }
            }
        }
    }
    Some(sujeto.to_string())
}

/// Fecha de vencimiento, «aaaa-mm-dd» (UTC).
pub fn vence(der: &[u8]) -> Option<String> {
    let c = Certificate::from_der(der).ok()?;
    let segundos = c.tbs_certificate.validity.not_after.to_unix_duration().as_secs() as i64;
    let (a, m, d) = fecha_civil(segundos.div_euclid(86_400));
    Some(format!("{a:04}-{m:02}-{d:02}"))
}

/// Días desde 1970-01-01 → (año, mes, día) (algoritmo de Howard Hinnant).
fn fecha_civil(dias: i64) -> (i64, u32, u32) {
    let z = dias + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod pruebas {
    #[test]
    fn fecha_civil_conocida() {
        assert_eq!(super::fecha_civil(0), (1970, 1, 1));
        assert_eq!(super::fecha_civil(20_454), (2026, 1, 1));
        assert_eq!(super::fecha_civil(11_016), (2000, 2, 29));
    }
}
