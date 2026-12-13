# SecureDoc Nepal: quick start

This is a coursework demonstration, not software audited for real secrets.

## Start the app on Kali or Linux

Open a terminal and enter these commands one at a time:

~~~sh
git clone https://github.com/tuashar0506/SecureDoc.git
cd SecureDoc
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py gui
~~~

Use Python 3.11 or newer. The first install needs an internet connection.

## Run the complete sample

1. On the Dashboard, enter a practice password with at least 12 characters.
2. Click **Run the complete sample** and wait while SecureDoc creates the practice keys.
3. The result confirms that Alice signed the sample, the signature was checked, and Bob opened it.
4. In **Practice workspace**, see the output folder, protected package, recovered copy, and demo fingerprint.
5. Click **Open folder** to see the files, or **Copy demo fingerprint** to copy the public fingerprint.

The example uses the same practice password for the CA, Alice, and Bob keys. Do not reuse a real password or upload private keys to GitHub. The app automatically trusts the root it created for this local demo. In real use, confirm a root fingerprint through a separate trusted channel.

## Protect your own document

1. Select **Protect a file** in the left menu.
2. Click **Browse** or drag a file from your file manager into the file field.
3. Check the file size shown below the field. SecureDoc supports files up to 16 MiB.
4. Click **Protect and verify**. Enter the same practice password when prompted.
5. The new .sdoc file is saved in the demo workspace. Your original file stays where it is.

## Open or check a package

1. Select **Open and verify**.
2. Choose a .sdoc package. The sample package is preselected after the complete demo. You can also drag a .sdoc file into the package field.
3. Choose **Verify and open** and enter the practice password to recover the document.
4. Or choose **Check signature only** to view the filename, signer, signer fingerprint, and recipient fingerprint without decrypting the file.
5. To require one specific signer, paste that signer's SHA-256 fingerprint into the optional expected-signer field before checking.

The **Certificates** page displays the public root, Alice, and Bob certificates, their expiry dates, and fingerprints. Use its copy buttons to copy a fingerprint. It never displays private keys. **Session activity** shows completed actions until you close the app. The Dark/Light selector changes the screen theme. **Open advanced tools** shows the detailed five-page interface.
