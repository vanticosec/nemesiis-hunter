import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import nemesiis_hunter as nh  # noqa: E402

SAMPLE = os.path.join(HERE, "sample_u_ex261209.log")


class HunterTests(unittest.TestCase):
    def setUp(self):
        self.findings = nh.scan([SAMPLE])

    def test_ignora_trafego_normal(self):
        uris = [f.uri for f in self.findings]
        self.assertNotIn("/index.aspx", uris)
        self.assertNotIn("/images/logo.png", uris)

    def test_detecta_alvo_winsxs(self):
        winsxs = [f for f in self.findings if "WinSxS" in f.uri]
        self.assertEqual(len(winsxs), 4)
        for f in winsxs:
            self.assertIn(f.severity, ("critica", "alta"))

    def test_detecta_rajada(self):
        burst = [f for f in self.findings if any("rajada" in r for r in f.reasons)]
        self.assertGreaterEqual(len(burst), 3)

    def test_detecta_unicode_codificado(self):
        f = [x for x in self.findings if "%E2%80%9D" in x.uri][0]
        self.assertTrue(any("Unicode" in r for r in f.reasons))
        self.assertEqual(f.severity, "critica")

    def test_detecta_arquivo_de_saida(self):
        f = [x for x in self.findings if x.uri == "/o_a1B2c3.txt"][0]
        self.assertTrue(any("o_XXXXXX" in r for r in f.reasons))

    def test_status_nao_altera_pontuacao(self):
        s404 = [f for f in self.findings if f.status == "404"][0]
        self.assertGreaterEqual(s404.score, 70)

    def test_sondagem_com_ip_de_ioc(self):
        f = [x for x in self.findings if x.uri == "/nemesiis-probe.aspx"][0]
        self.assertTrue(any("sondagem" in r for r in f.reasons))
        self.assertTrue(any("IOCs" in r for r in f.reasons))

    def test_webshell_conhecido(self):
        f = [x for x in self.findings if "_vti_a1b2c3.aspx" in x.uri][0]
        self.assertTrue(any("webshell" in r for r in f.reasons))

    def test_marcador_no_user_agent(self):
        f = [x for x in self.findings if x.client_ip == "198.51.100.98"][0]
        self.assertTrue(any("User-Agent" in r for r in f.reasons))
        self.assertIn(f.severity, ("alta", "critica"))

    def test_arquivo_nmx(self):
        f = [x for x in self.findings if x.uri == "/nmx_0a1b2c3d.txt"][0]
        self.assertTrue(any("nmx_" in r for r in f.reasons))


if __name__ == "__main__":
    unittest.main()
