# Naikon detections

Sigma rules for the behaviors in the report's detection table. They target how Naikon delivers its malware (side-loading, lure execution, persistence and exfiltration), not hashes, so they keep working when the group swaps backdoors.

| Rule | Behavior | ATT&CK | Log source | Level |
| --- | --- | --- | --- | --- |
| `naikon_unsigned_dll_sideload_user_writable_path.yml` | Unsigned DLL loaded by a program running from Temp, Downloads, AppData or Public | T1574.001 | Sysmon EID 7 | medium |
| `naikon_rainyday_fsecure_sideload_host.yml` | F-Secure `fsstm.exe` run outside Program Files | T1574.001, T1036.005 | Sysmon EID 1 / 4688 | high |
| `naikon_rainyday_encrypted_payload_file.yml` | `rdmin.src` payload file created | T1027 | Sysmon EID 11 | high |
| `naikon_office_lure_child_process.yml` | Word, Excel, PowerPoint or WordPad spawning a shell or LOLBin | T1204.002, T1566.001 | Sysmon EID 1 / 4688 | high |
| `naikon_run_key_user_writable_path.yml` | Run key pointing at a user-writable path | T1547.001 | Sysmon EID 13 | medium |
| `naikon_service_install_user_writable_path.yml` | New service whose binary is in a user-writable path | T1543.003 | System EID 7045 | high |
| `naikon_remote_thread_into_svchost.yml` | Non-system process injecting into svchost.exe | T1055 | Sysmon EID 8 | high |
| `naikon_dropbox_api_non_browser.yml` | Dropbox API queried by a process that isn't a browser or the Dropbox client | T1567.002 | Sysmon EID 22 | medium |
| `naikon_rtlo_filename.yml` | File name containing the U+202E right-to-left override | T1036.002 | Sysmon EID 11 | high |
![Diamond Model](diamond-model.png.png)

## Usage

```bash
pip install sigma-cli
sigma plugin install splunk        # or: microsoft365defender, elasticsearch, sentinelone...
sigma convert -t splunk --without-pipeline detections/
```

All rules are `status: experimental`. Before alerting on the medium-level rules, run them in hunt mode and allowlist per-user apps (Teams, Slack, VS Code) and software updaters.

## Coverage

`../attack-navigator/naikon_g0019_layer.json` maps 22 Naikon techniques. 11 have a rule here (green) and 11 are gaps (orange). To view it, open https://mitre-attack.github.io/attack-navigator/ and choose **Open Existing Layer → Upload from local**.
