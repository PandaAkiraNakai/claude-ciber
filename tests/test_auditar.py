"""Pruebas de regresión de skills/redes/scripts/auditar_config.py.

Uso: python3 -m unittest discover -s tests -v   (desde la raíz del repo)
Cada caso viene de un defecto real encontrado en la revisión del 2026-12-08.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
SCRIPT = RAIZ / "skills" / "redes" / "scripts" / "auditar_config.py"
CASOS = Path(__file__).resolve().parent / "casos"


def auditar(archivo, *extra):
    r = subprocess.run([sys.executable, str(SCRIPT), str(archivo), "--formato", "json", *extra],
                       capture_output=True, text=True, timeout=30)
    datos = json.loads(r.stdout) if r.stdout.strip().startswith("{") else {}
    reglas = {h["regla"]: h["severidad"] for h in datos.get("hallazgos", [])}
    return r.returncode, reglas, datos, r


def routeros(version):
    with tempfile.NamedTemporaryFile("w", suffix=".rsc", delete=False) as f:
        f.write(f"# 2026-01-01 00:00:00 by RouterOS {version}\n/ip address\nadd address=10.0.0.1/24 interface=ether1\n")
    codigo, reglas, _, _ = auditar(f.name)
    Path(f.name).unlink()
    return reglas


class Cisco(unittest.TestCase):
    def test_switch_inseguro_marca_lo_grave(self):
        codigo, reglas, _, _ = auditar(CASOS / "cisco-switch-inseguro.txt")
        self.assertEqual(codigo, 1)
        for regla in ("vty-sin-login", "snmp-comunidad-por-defecto", "enable-password", "username-password",
                      "vty-telnet", "http-server", "trunk-vlan-nativa-1", "dtp-puertos-dinamicos", "sin-port-security"):
            self.assertIn(regla, reglas)
        self.assertEqual(reglas["vty-sin-login"], "crítica")

    def test_router_endurecido_sin_hallazgos(self):
        codigo, reglas, _, _ = auditar(CASOS / "cisco-router-endurecido.txt")
        self.assertEqual((codigo, reglas), (0, {}))

    def test_texto_del_banner_no_es_configuracion(self):
        # El banner contiene la frase "enable password": no debe leerse como un comando.
        _, reglas, _, _ = auditar(CASOS / "cisco-packet-tracer-banner.txt")
        self.assertNotIn("enable-password", reglas)
        self.assertNotIn("enable-password-sobra", reglas)

    def test_banner_no_oculta_lo_que_viene_despues(self):
        _, reglas, _, _ = auditar(CASOS / "cisco-packet-tracer-banner.txt")
        self.assertIn("vty-sin-access-class", reglas)   # las VTY están después del banner

    def test_tipo_7_en_lineas_es_media_y_no_hace_fallar_el_laboratorio(self):
        codigo, reglas, _, _ = auditar(CASOS / "cisco-packet-tracer-banner.txt")
        self.assertEqual(reglas.get("password-tipo-7"), "media")
        self.assertEqual(codigo, 0)

    def test_banner_sin_cierre_no_se_traga_la_configuracion(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("hostname R9\nbanner motd #\nTexto sin cierre\nenable password cisco\nline vty 0 4\n no login\n")
        codigo, reglas, _, _ = auditar(f.name)
        Path(f.name).unlink()
        self.assertEqual(codigo, 1)
        self.assertIn("vty-sin-login", reglas)


class Asa(unittest.TestCase):
    def test_asa_no_se_audita_como_ios(self):
        codigo, reglas, datos, _ = auditar(CASOS / "cisco-asa.txt")
        self.assertEqual(codigo, 3)
        self.assertEqual(reglas, {})
        self.assertFalse(datos["soportada"])
        self.assertIn("ASA", datos["aviso"])


class MikroTik(unittest.TestCase):
    def test_inseguro(self):
        codigo, reglas, _, _ = auditar(CASOS / "mikrotik-inseguro.rsc")
        self.assertEqual(codigo, 1)
        for regla in ("routeros-antiguo", "sin-firewall", "servicio-telnet", "dns-abierto", "socks-habilitado"):
            self.assertIn(regla, reglas)

    def test_endurecido_no_tiene_altos(self):
        codigo, reglas, _, _ = auditar(CASOS / "mikrotik-endurecido.rsc")
        self.assertEqual(codigo, 0)
        self.assertEqual(set(reglas.values()), {"info"})

    def test_descartar_solo_invalid_no_cuenta_como_descarte_final(self):
        # Defecto original: el script daba esta configuración por buena (código 0).
        for caso in ("mikrotik-solo-descarta-invalid.rsc", "mikrotik-oficina-sin-descarte-final.rsc"):
            codigo, reglas, _, _ = auditar(CASOS / caso)
            self.assertEqual(reglas.get("input-sin-drop"), "alta", caso)
            self.assertEqual(codigo, 1, caso)

    def test_dns_abierto_es_alto_si_no_hay_descarte_final(self):
        _, reglas, _, _ = auditar(CASOS / "mikrotik-oficina-sin-descarte-final.rsc")
        self.assertEqual(reglas.get("dns-abierto"), "alta")

    def test_versiones_y_cve_2018_14847(self):
        # Afecta de 6.29 a 6.42; corregido en 6.40.8 (bugfix) y 6.42.1.
        for vulnerable in ("6.40.1", "6.41.3", "6.42", "6.29"):
            self.assertIn("routeros-antiguo", routeros(vulnerable), vulnerable)
        for parchada in ("6.40.9", "6.42.12", "6.49.17"):
            r = routeros(parchada)
            self.assertNotIn("routeros-antiguo", r, parchada)
            self.assertEqual(r.get("routeros-6"), "media", parchada)
        self.assertNotIn("routeros-6", routeros("7.16.2"))
        self.assertIn("routeros-muy-antiguo", routeros("6.20"))


class Salida(unittest.TestCase):
    def test_nunca_dice_limpio_ni_seguro(self):
        r = subprocess.run([sys.executable, str(SCRIPT), str(CASOS / "cisco-router-endurecido.txt")],
                           capture_output=True, text=True, timeout=30)
        texto = r.stdout.lower()
        self.assertIn("no es una auditoría completa", texto)
        self.assertIn("tipos de chequeo", texto)
        for palabra in ("limpio", "aprobada", "está segura", "es segura"):
            self.assertNotIn(palabra, texto)

    def test_json_trae_aviso_y_numero_de_chequeos(self):
        _, _, datos, _ = auditar(CASOS / "mikrotik-endurecido.rsc")
        self.assertGreater(datos["chequeos"], 10)
        self.assertIn("No es una auditoría completa", datos["aviso"])

    def test_archivo_inexistente_es_error_de_uso(self):
        codigo, _, _, _ = auditar(CASOS / "no-existe.txt")
        self.assertEqual(codigo, 2)


if __name__ == "__main__":
    unittest.main()
