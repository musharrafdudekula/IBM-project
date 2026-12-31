# Web Phishing Detection

[![Tests](https://github.com/musharrafdudekula/IBM-project/actions/workflows/tests.yml/badge.svg)](https://github.com/musharrafdudekula/IBM-project/actions/workflows/tests.yml)

A web app that checks a link for signs of phishing. It downloads the page, measures 45 signals from its address, content and domain age, and uses a machine learning model to estimate the risk. It also lists the reasons behind the result.

This was our final year college project, guided by IBM.

## Run it

You need Python 3.13.

```bash
git clone https://github.com/musharrafdudekula/IBM-project.git
cd IBM-project
pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000> and paste a link. The first start takes a few seconds longer because it trains the model.

## How it works

1. **Fetch:** `phishing/fetch.py` downloads the page. It refuses private and local addresses and limits time, size and redirects.
2. **Measure:** `phishing/features.py` runs 20 checks from the original project, such as HTTPS, link shorteners and empty links. `phishing/signals.py` adds 25 more, such as misspelled brand names, brand names on the wrong site, password fields and domain age.
3. **Predict:** a gradient boosting model estimates the phishing risk. If the page can't be loaded, the app says so and gives no verdict.

## Results

The first version scored 92% on its 2015-era dataset. On current websites it missed most phishing, so we collected new data and rebuilt the model. These tests use 579 phishing pages and 999 legitimate pages measured on 31 December 2026, always on sites the model had not seen:

| Test | Missed phishing | False alarms |
| --- | --- | --- |
| First version | 77.2% | 3.7% |
| **Current version** | **22.3%** | **11.6%** |

The harder test trains only on earlier reports and tests on 112 phishing pages reported from 16 December 2026:

| Test | Missed phishing | False alarms |
| --- | --- | --- |
| First version | 93.8% | 5.2% |
| **Current version** | **57.1%** | **11.0%** |

New phishing often looks different from older phishing, so the model needs fresh data regularly. False alarms are also uneven: 5.8% on popular sites, but about 15% on small ones. All results are in [model/metrics.json](model/metrics.json).

## Update the data

Run **Collect live data** from the repository's Actions tab, or run these commands:

```bash
python collect.py --per-class 1000
python evaluate.py
```

Collecting opens phishing pages. They are only downloaded as text and nothing on them runs, but GitHub Actions is still the better place for it than your own computer. The saved data holds measurements and hashes, not links.

## Limitations

- The app still misses many new phishing pages, and it flags some legitimate small sites. Treat the result as an estimate, not proof.
- Phishing pages come from a public list that may contain mistakes, and most listed pages are already offline.
- Some pages show automated visitors something different, and pages built with JavaScript are only partly visible to the app.
- The domain age is unknown for free hosting and for some country domains.

## Project structure

```text
app.py              Flask web app
train.py            Trains the model
collect.py          Measures current phishing and legitimate sites
evaluate.py         Tests the model on those sites
phishing/           Page download, checks and signals
model/              Test results (the trained model is saved here)
data/               Live data and the original dataset
notebooks/          Data exploration and model comparison
tests/              Automated tests
IBM-Project-8643-1658926409/
                    Coursework: planning, design, testing and assignments
```

Run the tests with `pip install pytest` and `python -m pytest`. To run the notebook, install `requirements-dev.txt`.

## Team

- [Musharraf D](https://github.com/musharrafdudekula) (team lead)
- [Rajagopal R](https://github.com/RAJA002)
- [Udhayakiran M](https://github.com/UDAYAKIRAN56)
- [Praveenkumar S](https://github.com/Parveen-Kumarr)

IBM project ID: IBM-Project-8643-1658926409. Team ID: PNT2022TMID16393.

## Data sources

- [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) (MIT licence) for phishing links
- [Tranco](https://tranco-list.eu/) for popular and smaller legitimate sites, and GitHub search for project sites
- [Phishing website detector](https://www.kaggle.com/eswarchandt/phishing-website-detector) on Kaggle, the original dataset used by the notebook and the first version
