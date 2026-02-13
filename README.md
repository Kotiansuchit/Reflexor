Reflexor
Context-Aware Reflected XSS Discovery Engine

Reflexor is a lightweight, high-signal reflected XSS discovery tool designed for bug bounty hunters and security researchers who want structured, context-aware testing instead of blind payload spraying.

It performs reflection probing, detects context (HTML / Attribute / JavaScript), and tests payloads intelligently — reducing noise and false positives.

🚀 Why Reflexor?

Most basic XSS scripts:

❌ Spray thousands of payloads blindly

❌ Report raw reflections as vulnerabilities

❌ Ignore execution context

❌ Overwrite previous results

Reflexor focuses on:

✅ Reflection pre-check using probe token

✅ Context detection (HTML / ATTR / JS)

✅ Encoded payload filtering

✅ Multi-threaded scanning

✅ Persistent results (append mode)

✅ Clean progress tracking

🧠 How Reflexor Works
1️⃣ Parameterized URL Input

Reflexor expects a list of URLs that already contain parameters.

Example:

https://target.com/search?q=FUZZ
https://example.com/page?id=123

2️⃣ Reflection Probe

It injects a probe token:

zXSS


If the probe is not reflected → parameter is skipped.

This avoids unnecessary payload testing.

3️⃣ Context Detection

Reflexor determines where the reflection appears:

Context	Example
HTML	<div>zXSS</div>
Attribute	<input value="zXSS">
JavaScript	<script>var x = "zXSS"</script>
4️⃣ Payload Testing

Only after reflection is confirmed, payloads from your file are injected.

Reflexor checks:

Raw payload presence

Basic HTML encoding filters (&lt;, &quot;, etc.)

Stops after first confirmed payload per parameter

⚙️ Installation
git clone https://github.com/YOUR_USERNAME/Reflexor.git
cd Reflexor
pip install requests


Python 3.8+ recommended.

🛠 Usage
python3 reflexor.py -l urls.txt -p payloads.txt -t 20

Arguments
Flag	Description
-l	File containing parameterized URLs
-p	Payload file
-t	Number of threads (default: 20)
📂 Output

Results are saved per domain inside:

results/


Example:

results/example.com.txt


Reflexor uses append mode, so previous findings are never deleted.

📌 Example Output
[+] Reflection in q (HTML) on target.com
[🔥] XSS CONFIRMED!
URL: https://target.com/search?q=<svg/onload=alert(1)>

🎯 Recommended Workflow

Reflexor works best as part of a larger workflow:

Gather parameterized URLs using:

ParamSpider

gau

katana

waybackurls

Run Reflexor:

python3 reflexor.py -l collected_urls.txt -p payloads.txt


Manually verify in browser.

⚠️ What Reflexor Is NOT

❌ It is not a DOM XSS scanner

❌ It does not execute JavaScript

❌ It is not a full crawler

❌ It does not replace manual testing

It is a reflected XSS discovery assistant, not an exploitation framework.

🧪 Design Philosophy

Reflexor was built with three principles:

Precision over noise

Context over blind injection

Stability over hype

🏗 Project Structure
Reflexor/
 ├── reflexor.py
 ├── payloads.txt
 ├── urls.txt
 └── results/

📈 Why This Project Matters

This tool demonstrates understanding of:

Reflection probing

Context-aware XSS detection

Multithreaded scanning

False-positive reduction

Secure result handling

Practical bug bounty workflow
