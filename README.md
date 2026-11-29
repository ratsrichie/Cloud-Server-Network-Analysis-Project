# Cloud Server Network Analysis Project

### CNT3004 — Project by Mason Lucier, Noah Nguyen, Richard Toms

A secure file-sharing system. A Python server runs on a Google Cloud VM, and a Python client on your own computer connects to it over an encrypted (TLS) connection to upload, download, list, and delete files. The server logs the speed of every transfer so you can analyze network performance afterward. Our group would also like to state that this file was made with formatting help of AI. AI was also used to assist with coding, felt like it would be smart to state this inside the github repo aswell. 

---


## Yotube Demo 
[Youtube] {https://youtu.be/-D5gd7ZIPUU}


## What's in this repo

| File | What it does |
|------|--------------|
| `server.py` | The file server. Runs on the VM, handles many clients at once, checks logins, stores files, and logs performance. |
| `client.py` | The program you run on your own computer to connect to the server and send commands. |
| `analysis.py` | Reads the server's performance log and prints a summary report. |
| `storage/` | Where the server keeps uploaded files (created automatically). |

**Requirements:** Python 3.9 or newer and OpenSSL. No extra Python packages needed.

> **Windows vs. Mac/Linux:** On Windows, type `python`. On Mac and Linux (including the VM), type `python3`.

---

## Part 1 — Set up the server (on the Google Cloud VM) 

### Step 1: Create the VM
1. In the Google Cloud Console, go to **Compute Engine → VM instances → Create instance**.
2. Choose **Debian 13** as the operating system. A small machine (e.g. `e2-small`) is enough.
3. Click **Create**, then write down the VM's **External IP** (for example `34.123.45.67`).

### Step 2: Open port 5001 in the firewall
1. Go to **VPC network → Firewall → Create firewall rule**.
2. Fill in:
   - **Direction:** Ingress
   - **Targets:** All instances in the network
   - **Source IPv4 ranges:** your own IP followed by `/32` (safest), or `0.0.0.0/0` to allow anyone
   - **Protocols and ports:** TCP, port `5001`
3. Click **Create**.

### Step 3: Upload the project files to the VM
1. Click **SSH** next to your VM to open a terminal in the browser.
2. Click **Upload file** at the top of the SSH window and select `server.py`, `client.py`, and `analysis.py`.
3. Put them in their own folder:
   ```bash
   mkdir cnt3004
   mv server.py client.py analysis.py cnt3004/
   cd cnt3004
   ```

### Step 4: Install Python and OpenSSL
```bash
sudo apt update
sudo apt install python3 openssl -y
```

### Step 5: Create the TLS certificate
Replace `YOUR_EXTERNAL_IP` with the VM's external IP **in both places**:
```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout server.key -out server.crt -days 365 -subj "/CN=YOUR_EXTERNAL_IP" -addext "subjectAltName=IP:YOUR_EXTERNAL_IP"
```
This creates two files:
- `server.key`: the private key. **Keep it on the VM. Never share it or upload it to GitHub.**
- `server.crt`: the certificate. Clients need a copy of this one (Step 1 of Part 2).

> ⚠️ If the VM's external IP ever changes (for example after stopping and restarting the VM), repeat this step and send clients the new `server.crt`. You can reserve a static IP under **VPC network → IP addresses** to avoid this.

### Step 6: Create a user account
```bash
python3 server.py --create-user student
```
Type a password and confirm it. Nothing shows on screen while you type; that's normal. Passwords are never saved as plain text. Only a salted hash goes into `users.json`.

### Step 7: Start the server
```bash
python3 server.py --host 0.0.0.0 --port 5001 --cert server.crt --key server.key
```
You should see:
```
TLS file server listening on 0.0.0.0:5001
```
Leave this window open. The server shows a message each time a client connects or disconnects. Press **Ctrl+C** to stop it.

> **Why `0.0.0.0` and not the external IP?** On Google Cloud, the VM doesn't directly own its external IP, so the server must listen on `0.0.0.0` ("all addresses"). The external IP is what **clients** use to connect.

---

## Part 2 — Connect from your computer (the client)

### Step 1: Get the certificate
In the VM's SSH window, click **Download file** and enter:
```
/home/YOUR_VM_USERNAME/cnt3004/server.crt
```
(Run `pwd` on the VM if you're unsure of the path.) Save `server.crt` in the **same folder** as `client.py` on your computer.

### Step 2: Start the client
Open a terminal (PowerShell on Windows) in that folder and run:
```bash
python client.py --host YOUR_EXTERNAL_IP --port 5001 --ca-cert server.crt
```

### Step 3: Log in
Enter the username and password you created in Part 1, Step 6. When you see the `cloud>` prompt, you're connected.

---

## Part 3 — Client commands

| Command | What it does |
|---------|--------------|
| `dir` | List files and folders on the server |
| `dir reports` | List what's inside the `reports` folder |
| `upload notes.txt` | Upload a file. The server gives it an ID automatically (e.g. `TS001_notes.txt`). |
| `upload notes.txt reports/TS005_notes.txt` | Upload with a name and location you choose |
| `download TS001_notes.txt` | Download a file to your current folder |
| `download TS001_notes.txt my_copy.txt` | Download and save it under a different name |
| `delete TS001_notes.txt` | Delete a file from the server |
| `subfolder create reports` | Create a folder on the server |
| `subfolder delete reports` | Delete a folder (only works if it's empty) |
| `quit` | Disconnect |

### How files are named
The server labels every file by type:

| Prefix | File type | Example |
|--------|-----------|---------|
| `TS` | Text (`.txt`, `.csv`, `.py`, `.json`, …) | `TS001_notes.txt` |
| `AU` | Audio (`.mp3`, `.wav`, `.flac`, …) | `AU001_song.mp3` |
| `VD` | Video (`.mp4`, `.mov`, `.mkv`, …) | `VD001_clip.mp4` |
| `OT` | Anything else | `OT001_data.bin` |

If you choose your own name when uploading, it must follow this format (`PREFIX###_name.ext`) and use the right prefix for the file type. If a file with that name already exists, the client asks whether to overwrite it.

All paths are inside the server's `storage/` folder. Paths that try to escape it (like `../users.json`) are blocked.

---

## Part 4 — Analyze network performance

The server records every operation in `network_metrics.csv` on the VM: file name, size, transfer time, throughput, and response time. To see a summary, run this on the VM (in the `cnt3004` folder):
```bash
python3 analysis.py
```
The report shows the average and median upload and download speeds, average response times, and a table of every transfer.

### Making large test files
To test with big files, generate them on your computer instead of downloading them:
```bash
python -c "import os; open('test_100MB.bin','wb').write(os.urandom(100*1024*1024))"
```
Change `100` to any size in MB. **Don't commit large test files to GitHub.**

---

## Troubleshooting

| Problem | Fix |
|---------|-----|
| `Cannot assign requested address` when starting the server | Use `--host 0.0.0.0`, not the external IP. |
| `TLS is required` | Add `--cert server.crt --key server.key` to the server command. |
| `Create an account first` | Run `python3 server.py --create-user USERNAME` first. |
| Client times out or says `Connection refused` | Make sure the server is running, the firewall rule for TCP 5001 exists, and you're using the VM's **external** IP. |
| `certificate verify failed` | The certificate doesn't match the IP you're connecting to. Make a new one (Part 1, Step 5) with the current external IP and copy the new `server.crt` to your computer. |
| `Authentication failed` | Wrong username or password. |
| `Directory not empty` | Delete the files inside the folder first. |

---

## Security notes
- **Encrypted connection:** all commands and file data travel over TLS 1.2 or newer.
- **Safe login:** the password is never sent over the network. The server sends a random challenge, and the client answers with an HMAC proof.
- **Stored passwords:** saved only as salted PBKDF2 hashes in `users.json`.
- **Protected storage:** clients can only reach files inside `storage/`.
- **Don't commit secrets:** keep `users.json`, `server.key`, `server.crt`, `network_metrics.csv`, and test files out of GitHub by adding them to `.gitignore`:
  ```
  users.json
  server.key
  server.crt
  network_metrics.csv
  storage/*
  !storage/placeholder
  *.bin
  ```
