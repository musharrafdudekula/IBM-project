# Web Phishing Detection

[![Tests](https://github.com/musharrafdudekula/IBM-project/actions/workflows/tests.yml/badge.svg)](https://github.com/musharrafdudekula/IBM-project/actions/workflows/tests.yml)

A web app that checks a link for signs of phishing. It downloads the page, measures 20 features of the address and content, and uses a machine learning model to estimate the risk. It also lists the reasons behind the result.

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
2. **Measure:** `phishing/features.py` turns the page into 20 features, such as HTTPS, link shorteners, extra subdomains, empty links and forms that send data elsewhere.
3. **Predict:** a gradient boosting model estimates the phishing risk. If the page can't be loaded, the app says so and gives no verdict.

## Results

The model in the app was tested with 5-fold cross-validation on 11,055 websites:

| Accuracy | Phishing precision | Phishing recall | Phishing F1 |
| --- | --- | --- | --- |
| 92.2% | 93.3% | 88.8% | 91.0% |

About half of the dataset's rows are exact duplicates, so identical rows are kept in the same fold. The [notebook](notebooks/Phishing_URL_Detection.ipynb) compares ten models on all 30 dataset features with a random 80/20 split, where the best reach about 97%. That score is higher partly because the random split puts duplicates in both sets.

The app uses 20 of the 30 features. The others depend on services that have closed or on data that can't be measured reliably for a live page, or gave misleading results.

Retrain the model with `python train.py`.

## Limitations

- The dataset is old, and phishing has changed since. For example, many phishing sites now use valid HTTPS certificates.
- The scores come from the dataset, not from a test on current phishing sites.
- Pages that build their content with JavaScript are only partly visible to the app.
- Treat the result as an estimate, not proof that a site is safe.

## Project structure

```text
app.py              Flask web app
train.py            Trains and evaluates the model
phishing/           Page download and feature extraction
model/              Model metrics (the trained model is saved here)
data/               Dataset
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

## Dataset

[Phishing website detector](https://www.kaggle.com/eswarchandt/phishing-website-detector) on Kaggle.
