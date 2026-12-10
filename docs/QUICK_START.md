
# SecureDoc Nepal: quick start

This guide uses the simple desktop screen. It is a coursework demonstration, not software audited for real secrets.

## Start the app on Kali or Linux

Open a terminal and enter these commands one at a time:

```sh
git clone https://github.com/tuashar0506/SecureDoc.git
cd SecureDoc
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py gui
```

Use Python 3.11 or newer. The first install needs an internet connection.

## Run the complete sample

1. On the first screen, type a demo password with at least 12 characters.
2. Click **Set up and run example**. Wait while the app creates practice keys.
3. Read the result at the bottom. It shows where the files were saved, confirms the signature check, and confirms Bob opened the protected sample.
4. Keep the demo folder if you need to show the generated files. Do not upload private keys or passwords to GitHub.

For this local example, the app creates its own root certificate and uses its fingerprint for the demonstration. In real use, a fingerprint must be checked through a separate trusted channel.

## Try your own document

After the sample finishes, use **Choose a document · protect and check it**. Select a file and enter the same demo password. The app saves a new .sdoc package in the displayed demo folder. Alice signs the package; it is addressed to Bob.

To open a package, choose **Open a protected .sdoc file**, select the package, and enter the same demo password. The recovered copy is saved in the demo folder. **Check a signature only** checks the signature and certificate trust without decrypting the document.

The app does not overwrite an existing output. Running the sample again creates another new demo folder.

For the original detailed screens, click **Advanced tools**.
