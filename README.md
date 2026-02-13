Reflexor – Context-Aware XSS Discovery Engine
A Lightweight, Multi-Threaded Reflected XSS Scanner for Security Researchers

Overview
Reflexor is a context-aware reflected Cross-Site Scripting (XSS) discovery engine designed for bug bounty hunters and security researchers. It focuses on reflection detection, execution context identification, payload validation, and reduction of false positives.
Key Features
•	Reflection probing before payload injection
•	Execution context detection (HTML / Attribute / JavaScript)
•	Multi-threaded high-speed scanning
•	False-positive reduction via encoding checks
•	Per-domain result storage (append mode)
•	Designed for automation-assisted manual testing
How Reflexor Works
1.	Input parameterized URLs and payload list.
2.	Inject probe string (zXSS) to detect reflection.
3.	Identify context of reflection (HTML, Attribute, or JS).
4.	Inject payloads intelligently per parameter.
5.	Validate raw, unescaped reflection before reporting.
6.	Save confirmed findings to domain-specific result files.
Usage
Command:
python3 reflexor.py -l urls.txt -p payloads.txt -t 20
Output
Findings are saved in the 'results/' directory, with one file per domain. Results are appended and never overwrite previous findings.
Recommended Workflow
•	Collect parameterized URLs (ParamSpider / gau / katana).
•	Run Reflexor for reflection validation.
•	Manually verify execution in browser.
•	Report responsibly.
Disclaimer
Reflexor is intended strictly for authorized security testing and educational purposes. Always ensure you have proper permission before testing any target.
