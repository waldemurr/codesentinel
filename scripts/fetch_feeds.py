"""Mirror CISA KEV locally so dependency enrichment works offline. EPSS: add the daily CSV the same way."""
import pathlib, urllib.request
URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
out = pathlib.Path("data"); out.mkdir(exist_ok=True)
urllib.request.urlretrieve(URL, out / "kev.json"); print("wrote data/kev.json")
