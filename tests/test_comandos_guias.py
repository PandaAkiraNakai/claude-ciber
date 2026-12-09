"""Los comandos `rg` que aparecen en las guías tienen que funcionar tal como están escritos.

Dos defectos reales motivan estas pruebas: un `rg` sin ruta, que se queda esperando la
entrada estándar cuando lo ejecuta un asistente, y una expresión regular inválida.
"""
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent


def comandos_rg():
    """Devuelve (archivo, comando) por cada comando que empieza con `rg` en un bloque de código."""
    salida = []
    for md in sorted((RAIZ / "skills").rglob("*.md")):
        en_bloque, pendiente = False, ""
        for linea in md.read_text(encoding="utf-8").splitlines():
            if linea.strip().startswith("```"):
                en_bloque, pendiente = not en_bloque, ""
                continue
            if not en_bloque:
                continue
            if pendiente:
                pendiente += "\n" + linea
            elif linea.startswith("rg "):
                pendiente = linea
            else:
                continue
            if not pendiente.rstrip().endswith("\\"):
                salida.append((md.relative_to(RAIZ).as_posix(), pendiente))
                pendiente = ""
    return salida


def preparar(carpeta: Path):
    clave_ejemplo = "AKIA" + "IOSFODNN7" + "EXAMPLE"          # clave de ejemplo de la documentación de AWS
    (carpeta / "a.js").write_text(
        f'const k = "{clave_ejemplo}";\n'
        'const password = "superSecreta123";\n'
        "el.innerHTML = x;\n"
        "<div dangerouslySetInnerHTML={{__html: x}} />\n"
        "app.post('/webhook', (req, res) => { run(req.body) })\n"
        "db.$queryRawUnsafe(`select * from t where id = ${id}`)\n"
        "require('child_process').execSync(cmd)\n", encoding="utf-8")
    (carpeta / "llave").write_text("-----BEGIN OPENSSH " + "PRIVATE KEY-----\nabc\n", encoding="utf-8")
    (carpeta / "v.blade.php").write_text("{!! $x !!}\n{{ nombre | safe }}\n", encoding="utf-8")
    (carpeta / "app").mkdir()
    (carpeta / "app" / "route.ts").write_text("'use server'\nexport async function GET() {}\n", encoding="utf-8")


def ejecutar(comando: str, carpeta: Path):
    """Corre el comando con la entrada estándar abierta y sin datos, como cuando lo ejecuta un asistente.

    En esas condiciones, un `rg` sin ruta se queda esperando: se devuelve None como código.
    """
    lectura, escritura = os.pipe()
    proceso = subprocess.Popen(["bash", "-c", comando], cwd=carpeta, stdin=lectura,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        salida, error = proceso.communicate(timeout=10)
        return proceso.returncode, salida, error
    except subprocess.TimeoutExpired:
        proceso.kill()
        proceso.communicate()
        return None, "", "se quedó colgado (¿falta la ruta?)"
    finally:
        os.close(lectura)
        os.close(escritura)


@unittest.skipUnless(shutil.which("rg"), "ripgrep no está instalado")
class ComandosRg(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.comandos = comandos_rg()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.carpeta = Path(cls.tmp.name)
        preparar(cls.carpeta)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_hay_comandos_que_probar(self):
        self.assertGreaterEqual(len(self.comandos), 6)

    def test_todos_terminan_y_su_expresion_regular_es_valida(self):
        for archivo, comando in self.comandos:
            with self.subTest(archivo=archivo, comando=comando[:60]):
                codigo, _, error = ejecutar(comando, self.carpeta)
                self.assertIsNotNone(codigo, f"{archivo}: {error}")
                self.assertIn(codigo, (0, 1), f"{archivo}: {error.strip()[:200]}")
                self.assertNotIn("regex parse error", error)

    def test_todos_llevan_una_ruta(self):
        for archivo, comando in self.comandos:
            primero = re.split(r"\s\|\s", comando.replace("\\\n", " "))[0]
            ultimo = shlex.split(primero)[-1]
            with self.subTest(archivo=archivo, comando=comando[:60]):
                self.assertTrue(ultimo == "." or "/" in ultimo, f"sin ruta al final: {ultimo!r}")

    def _salida(self, fragmento):
        comando = next(c for _, c in self.comandos if fragmento in c)
        return ejecutar(comando, self.carpeta)[1]

    def test_el_de_secretos_encuentra_los_tres_tipos(self):
        salida = self._salida("AKIA[0-9A-Z]{16}")
        self.assertIn("a.js:1:", salida)     # clave tipo AWS
        self.assertIn("a.js:2:", salida)     # contraseña en el código
        self.assertIn("llave:1:", salida)    # llave privada

    def test_el_de_xss_encuentra_blade_y_react(self):
        salida = self._salida("dangerouslySetInnerHTML")
        for esperado in ("a.js:3:", "a.js:4:", "v.blade.php:1:", "v.blade.php:2:"):
            self.assertIn(esperado, salida)


if __name__ == "__main__":
    unittest.main()
