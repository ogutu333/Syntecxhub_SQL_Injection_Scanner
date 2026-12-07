# SQL Injection Detection Scanner

**Week 3: Syntecxhub Cybersecurity Internship Project**

This project started with a simple question: *Can I build a tool that identifies possible SQL injection activity, explains why it flagged something and gives someone enough information to investigate it further?*

The result is a Python-based SQL Injection Detection Scanner that tests application parameters in a controlled environment, analyses HTTP responses, identifies potential SQL injection indicators and generates structured reports.

I tested it against **Damn Vulnerable Web Application (DVWA)** running locally in Docker.

I approached the project with a SOC mindset: detecting an indicator is only the beginning. The evidence needs to be recorded, the result needs to be assessed, failed checks need to be visible and findings must not be presented as confirmed vulnerabilities without further investigation.

---

## Project Overview

SQL Injection is a web application vulnerability that occurs when user input is handled unsafely and interferes with the SQL queries an application sends to its database.

Depending on how the application handles that input, an attacker may be able to manipulate database queries, access information they should not have access to or interfere with application data.

For this project, I built a scanner that sends controlled test inputs to application parameters and examines the responses for possible SQL injection indicators.

The scanner currently supports two detection approaches:

- **Error-based detection:** Looks for SQL-related error messages that appear in responses during testing.
- **Boolean-based detection:** Compares responses from baseline, TRUE, and FALSE test conditions to identify differences in returned database content.

I also worked on making the scanner more reliable. It now tracks whether assessments were completed, records request failures, consolidates related indicators into findings, assigns heuristic confidence levels and produces JSON and CSV reports.

The testing was performed against my own local DVWA environment, not a live third-party website.

## Project Objectives

My main objectives were to:

1. Build a Python tool that sends controlled HTTP requests to application parameters.
2. Implement basic error-based and boolean-based SQL injection detection.
3. Analyse application responses instead of relying on payloads alone.
4. Collect evidence that explains why a parameter was flagged.
5. Introduce request timeouts and rate limiting.
6. Support concurrent assessment of configured parameters.
7. Handle failed requests without presenting an incomplete assessment as successful.
8. Generate structured reports that can be reviewed after a scan.
9. Write automated tests for the scanner's detection and reliability logic.
10. Keep the project restricted to authorised local testing.

## Why I Built It with a SOC Mindset

In a SOC environment, an alert is not automatically a confirmed incident. It is something that needs to be examined.

The same thinking influenced how I developed this scanner.

For example, finding the words `SQL syntax` in a response is useful, but it does not tell the whole story. I need to understand whether the indicator appeared in the normal response, whether it appeared after a test input and whether other evidence supports the observation.

I also wanted the scanner to communicate when it could not complete an assessment. A failed request should not quietly become a clean result.

I focused on four things:

| SOC consideration | How I approached it |
|---|---|
| Detection | Identify possible SQL injection indicators using controlled tests |
| Evidence | Record the parameter, detection method and supporting observations |
| Assessment | Combine detection results and assign a heuristic confidence level |
| Reporting | Record findings, scan status and failed checks for further review |

---

## Features

| Feature | What it does |
|---|---|
| Local target validation | Restricts scanning to localhost addresses |
| DVWA authentication | Authenticates with the local testing application |
| Error-based detection | Searches for recognised SQL error signatures |
| Boolean-based detection | Compares baseline, TRUE and FALSE responses |
| Response analysis | Extracts relevant database output before comparison |
| Evidence collection | Records the indicators supporting a finding |
| Confidence scoring | Assigns High, Medium or Low heuristic confidence |
| Request timeouts | Prevents requests from waiting indefinitely |
| Rate limiting | Controls the delay between requests |
| Concurrency | Uses `ThreadPoolExecutor` to support multiple parameters |
| Failure handling | Records unsuccessful requests and incomplete assessments |
| Scan status tracking | Reports Completed, Incomplete or Failed |
| JSON reporting | Stores detailed scan results and parameter statuses |
| CSV reporting | Exports findings for easier review |
| Logging | Records important scan activity and errors |
| Automated testing | Uses Pytest to check scanner behaviour |

---

## How It Works

The scanner follows a sequence of steps rather than immediately sending test inputs to the target.

### 1. Target validation

Before scanning, the application validates the configured target URL.

It permits local addresses such as:

- `localhost`
- `127.0.0.1`
- `::1`

It also checks the URL scheme and rejects URLs containing embedded credentials.

This is an intentional restriction. The project is designed for a local lab.

### 2. Authentication and security-level verification

The scanner authenticates with DVWA using credentials supplied through environment variables.

DVWA uses CSRF tokens in its login and security-setting workflows. The scanner retrieves the required token and submits it with the relevant request.

After authentication, it sets the DVWA security level to Low and verifies that the application actually accepted the change.

This verification became particularly important during development because I initially assumed the security level had changed when it had not.

### 3. Baseline request

Before sending detection payloads, the scanner sends a normal request to the configured parameter.

This gives it a reference response.

Without a baseline, it would be difficult to tell whether a difference in a later response was caused by the test input or was already part of the application's normal behaviour.

### 4. Controlled test requests

The scanner sends the configured error-based and boolean-based test inputs.

It then analyses the responses and records any indicators.

### 5. Evidence analysis

The scanner checks for SQL error signatures and compares the relevant database output from the boolean tests.

It does not rely only on the overall HTML response length. That distinction mattered during development because the submitted input can appear in the response even when the actual database result has not changed.

### 6. Finding classification

When evidence is detected, the scanner combines the results into one finding for the parameter.

For example, if both error-based and boolean-based checks identify indicators, they are recorded together rather than being presented as unrelated findings.

### 7. Scan status and reporting

Finally, the scanner calculates the assessment status, records the duration and number of findings and saves the results in JSON and CSV formats.

This makes it possible to distinguish between a completed assessment and one where some checks could not be performed.

---

## Detection Methods

### Error-based SQL injection detection

Some applications expose database error messages when they receive unexpected input.

The scanner sends controlled inputs and checks the resulting response for known SQL error signatures.

The signatures currently include indicators associated with:

- SQL syntax errors
- MySQL
- SQLite
- PostgreSQL
- Oracle
- SQLSTATE

The scanner also compares the tested response against the baseline. This helps distinguish an error indicator introduced during testing from one that may already have been present.

**Why this matters:** Database errors can reveal how an application handles user input and may provide evidence of unsafe query construction.

However, a matching error signature alone does not confirm SQL injection. It needs to be interpreted in context.

### Boolean-based SQL injection detection

Boolean-based detection looks at how an application responds when a condition evaluates as TRUE compared with one that evaluates as FALSE.

The scanner sends three relevant requests:

1. **Baseline:** A normal request.
2. **Boolean TRUE:** A test condition expected to return the same database record as the baseline.
3. **Boolean FALSE:** A test condition expected to return a different result.

The scanner compares the returned database fields.

For the DVWA test case, the expected behaviour is that the baseline and TRUE responses contain matching database results, while the FALSE response differs.

An important part of this implementation was excluding the displayed `ID` line from the comparison. That line contains the submitted input, so comparing it would introduce differences that do not necessarily represent changes in the database result.

**Why this matters:** Comparing application behaviour provides more useful evidence than simply checking whether a request returned HTTP 200 or whether the HTML response length changed.

---

## Understanding the Findings

The scanner uses the evidence collected by its detection methods to classify findings.

### Confidence levels

| Confidence | Meaning |
|---|---|
| High | Both error-based and boolean-based checks produced indicators |
| Medium | One of the detection methods produced an indicator |
| Low | No detection indicators were observed |

These are heuristic evidence categories, not statistical probabilities.

A High confidence result does not mean that exploitation has been proven. It means that more than one detection method produced supporting evidence.

### Finding classification

When an indicator is detected, the scanner records:

- The affected parameter
- The finding description
- The detection method or methods
- Severity label
- Confidence level
- Evidence
- HTTP status
- Validation status

The current finding is labelled **Possible SQL Injection**, with a severity of **Requires review** and a validation status of **Requires manual validation**.

I deliberately kept the wording cautious. The scanner identifies possible indicators; a human analyst still needs to validate the finding.

---

## Project Structure

```text
SQLi-Detection-Scanner/
│
├── scanner/
│   ├── __init__.py
│   ├── main.py
│   ├── scanner.py
│   ├── payloads.py
│   ├── detector.py
│   ├── response_analyzer.py
│   ├── rate_limiter.py
│   └── reporter.py
│
├── config/
│   └── settings.json
│
├── logs/
│   └── scan.log
│
├── reports/
│   ├── findings.json
│   └── findings.csv
│
├── tests/
│   ├── test_detector.py
│   ├── test_payloads.py
│   ├── test_rate_limiter.py
│   └── test_scanner.py
│
├── .gitignore
├── requirements.txt
├── README.md
└── notes.md
```

### Main components

| File | Responsibility |
|---|---|
| `main.py` | Loads configuration, starts the assessment and displays the summary |
| `scanner.py` | Handles target validation, authentication, HTTP requests and scan execution |
| `payloads.py` | Stores the SQL injection test inputs and error signatures |
| `detector.py` | Evaluates detection results, confidence and finding classification |
| `response_analyzer.py` | Extracts database output, compares responses and identifies error signatures |
| `rate_limiter.py` | Controls the delay between requests |
| `reporter.py` | Generates JSON and CSV reports |

I kept the code separated into modules so that the detection logic, HTTP communication, response analysis and reporting could be tested and maintained independently.

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Python 3 | Main programming language |
| Requests | HTTP communication with DVWA |
| Pytest | Automated testing |
| ThreadPoolExecutor | Concurrent parameter assessment |
| Docker | Running the vulnerable testing application |
| DVWA | Local SQL injection testing target |
| Kali Linux | Development and testing environment |
| Git and GitHub | Version control and project hosting |

---

## Lab Environment

I used a local DVWA instance running in Docker.

| Component | Setup |
|---|---|
| Operating system | Kali Linux |
| Target application | DVWA |
| Deployment | Docker |
| Base URL | `http://127.0.0.1:4280` |
| SQL injection endpoint | `/vulnerabilities/sqli/` |
| Security level | Low |
| Configured parameter | `id` |

The target was intentionally vulnerable and under my control.

This allowed me to observe the application's responses, test the detection logic and investigate unexpected behaviour without scanning systems outside my lab.

---

## Installation and Setup

### 1. Create a virtual environment

```bash
python -m venv venv
```

Activate it:

```bash
source venv/bin/activate
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Start the local DVWA environment

Start your own DVWA Docker environment and make sure it is accessible at:

```text
http://127.0.0.1:4280
```

Complete the DVWA setup and make sure you can log in through the browser.

### 4. Set the DVWA credentials

The scanner reads the credentials from environment variables.

```bash
export DVWA_USERNAME="admin"
export DVWA_PASSWORD="password"
```

You will need to set these again when opening a new terminal session.

I used environment variables rather than putting credentials directly into the Python files. This keeps authentication details out of the source code.

**Never commit real passwords or credentials to GitHub.**

---

## Configuration

The scanner uses:

```text
config/settings.json
```

Current configuration:

```json
{
    "target_url": "http://127.0.0.1:4280/vulnerabilities/sqli/",
    "parameters": ["id"],
    "workers": 1,
    "delay": 1.0,
    "timeout": 5
}
```

| Setting | Purpose |
|---|---|
| `target_url` | The local DVWA SQL injection endpoint |
| `parameters` | The application parameters to assess |
| `workers` | Number of concurrent workers |
| `delay` | Delay between requests |
| `timeout` | Maximum time to wait for an HTTP response |

The current configuration uses one worker and a one-second delay. I kept the initial setup conservative so that testing would remain controlled and predictable.

The scanner also validates the target URL in its own code. Changing the configuration does not remove the localhost restriction.

---

## Running the Scanner

With DVWA running, the virtual environment activated and the credentials exported, run:

```bash
python -m scanner.main
```

The scanner will:

1. Load the settings.
2. Validate the target.
3. Authenticate with DVWA.
4. Verify the security level.
5. Send the baseline request.
6. Run the configured detection checks.
7. Analyse the responses.
8. Record findings and parameter statuses.
9. Display a scan summary.
10. Save the reports.

---

## Sample Results

During my local DVWA test, the scanner successfully authenticated, verified the Low security level and assessed the configured `id` parameter.

The terminal output looked like this:

```text
INFO Starting SQL injection assessment
INFO Connecting to DVWA login page
INFO DVWA authentication successful
INFO DVWA security level verified: Low
INFO Scanning parameter: id
WARNING Database error indicator detected in parameter id
WARNING Boolean-based indicator detected in parameter id
INFO Scan completed in 5.06 seconds. Findings: 1

Scan finished.
Scan status: Completed
Parameters assessed: 1
Findings: 1
Reports saved to reports/
```

### What the result tells me

- Authentication was successful.
- The expected DVWA security level was verified.
- The `id` parameter was assessed.
- Both detection methods identified indicators.
- The scanner completed the configured assessment.
- One consolidated finding was generated.

The important distinction is that **Completed** describes the assessment process, not whether the application is secure.

Likewise, one finding does not mean one confirmed vulnerability. It means one parameter produced evidence that needs review.

---

## Reporting and Logging

I wanted the scanner to leave behind something useful after it finished running.

In an investigation, relying on terminal output alone is not ideal. A report makes it easier to revisit what happened, review the evidence, and understand whether the assessment completed.

### JSON report

Saved to:

```text
reports/findings.json
```

The JSON report contains:

- Target URL
- Scan duration
- Overall scan status
- Number of parameters assessed
- Total findings
- Finding details
- Parameter-level statuses
- Errors recorded during assessment

Example:

```json
{
    "target": "http://127.0.0.1:4280/vulnerabilities/sqli/",
    "scan_duration": 5.06,
    "scan_status": "Completed",
    "total_parameters": 1,
    "total_findings": 1,
    "findings": [
        {
            "parameter": "id",
            "detection_method": "Error-based, Boolean-based",
            "finding": "Possible SQL Injection",
            "severity": "Requires review",
            "confidence": "High",
            "evidence": [
                "Error-based indicator: sql syntax",
                "Boolean-based indicator: Baseline and TRUE responses returned matching SQL results, while the FALSE response differed."
            ],
            "http_status": 200,
            "validation_status": "Requires manual validation"
        }
    ],
    "parameter_results": [
        {
            "parameter": "id",
            "status": "Completed",
            "errors": []
        }
    ]
}
```

### CSV report

Saved to:

```text
reports/findings.csv
```

The CSV focuses on the findings and includes:

- Parameter
- Finding
- Detection method
- Severity
- Confidence
- Evidence
- HTTP status
- Validation status

This makes it easier to review findings in a spreadsheet.

### Log file

Saved to:

```text
logs/scan.log
```

The log records important events such as:

- Authentication attempts and results
- Security-level verification
- Parameter scanning
- Detection warnings
- Request failures
- Scan completion and duration

From a SOC perspective, logs are useful because they provide a record of what the tool did, rather than only showing the final result.

---

## Testing

I used Pytest to check the scanner's individual components and its overall behaviour.

The tests cover:

- SQL error signature detection
- Boolean-based response comparison
- Confidence scoring
- Finding classification
- Payload definitions
- Rate limiter behaviour
- Baseline request failures
- Error-based request failures
- Boolean request failures
- Parameter-level status handling
- Overall scan status
- Empty parameter configuration

### Run the tests

From the project directory:

```bash
python -m pytest -v
```

### Test result

The latest full test run completed with:

```text
30 passed
```

I also ran the scanner against the local DVWA application and confirmed that it could authenticate, verify the security level, perform the configured checks and generate a finding.

The two tests serve different purposes:

- **Automated tests** check whether individual functions and expected behaviours work correctly.
- **Live DVWA testing** checks how the scanner behaves when communicating with an actual vulnerable web application.

Passing the tests does not prove that the scanner detects every SQL injection vulnerability. It confirms that the tested behaviours worked as expected.

---

## SOC Relevance

Although this is a small local security testing project, several parts of its design relate to tasks performed in security operations.

| Project component | Related SOC activity |
|---|---|
| Error-based detection | Identifying suspicious application responses |
| Boolean-based detection | Analysing application behaviour and comparing evidence |
| Evidence collection | Documenting why an alert or finding was raised |
| Confidence scoring | Communicating the strength of available evidence |
| Scan status tracking | Identifying gaps in an assessment |
| Logging | Maintaining a record of tool activity |
| JSON and CSV reports | Supporting investigation and documentation |
| Manual validation status | Keeping detection separate from confirmation |

If I were reviewing this finding as an analyst, I would not immediately label it a confirmed vulnerability.

I would first establish:

1. Which application and parameter were involved?
2. What was the normal response?
3. Which test caused the SQL error indicator?
4. Did the TRUE and FALSE responses behave as expected?
5. Were all required requests successful?
6. Is there enough evidence to justify further investigation?
7. Can the behaviour be reproduced in the authorised testing environment?

That is the distinction I wanted the project to reflect: **a detection result should give an analyst somewhere useful to start, not make the investigation decision for them.**

---

## Limitations and Security Considerations

This is a learning and portfolio project, not a replacement for professional vulnerability assessment tools.

Current limitations include:

- The scanner currently focuses on GET parameters.
- Boolean-based comparison is designed around the response structure observed in DVWA.
- Error detection depends on the configured SQL error signatures.
- It does not support every database engine or SQL injection technique.
- It does not attempt to prove data extraction or exploitation.
- A lack of detected indicators does not prove that an application is secure.
- A detected indicator requires manual validation.
- Confidence scores are heuristic, not statistical probabilities.
- Authentication currently follows DVWA's login and security-level workflow.
- Target validation is restricted to localhost addresses.

The project uses request timeouts and rate limiting to keep testing controlled.

Credentials are supplied through environment variables.

Only use the scanner against systems you own or have explicit permission to assess.

---

## What I Learned

This project taught me quite a bit about the difference between writing a tool that sends requests and building one that produces results someone can actually investigate.

I learned how to:

- Work with HTTP requests and application authentication in Python.
- Understand how user input can affect SQL query behaviour.
- Use error-based and boolean-based detection techniques.
- Establish a baseline before comparing application responses.
- Extract relevant information from HTML responses.
- Handle CSRF tokens in an authenticated workflow.
- Implement timeouts, rate limiting, and concurrent execution.
- Handle failed requests without hiding incomplete assessments.
- Use Pytest and mocking to test application behaviour.
- Generate JSON and CSV security reports.
- Use logging to keep track of what happened during an assessment.
- Manage source code and generated files with Git.

One of my biggest takeaways was that **a result without context can be misleading**.

A scanner might identify an error, but an analyst still needs to understand where it came from, whether it is relevant, and whether the available evidence supports the finding.

That is why I spent time improving response comparison, failure handling, evidence collection, and reporting rather than focusing only on adding more payloads.

---

## Future Improvements

There is still room to build on this project.

Some improvements I would like to explore include:

- Adding support for POST parameters.
- Improving response analysis for different application structures.
- Expanding database-specific error signatures.
- Adding more advanced boolean-based detection techniques.
- Supporting configurable authentication workflows.
- Improving request-level evidence in reports.
- Adding integration tests against additional local applications.
- Exploring how findings could be forwarded into a SIEM for monitoring and investigation.

These improvements would help make the tool more flexible and make its output more useful in a broader security operations workflow.

---

## Conclusion

Building this scanner was a practical exercise in application security, Python development, troubleshooting, and security reporting.

I started by trying to detect SQL injection indicators. Along the way, I had to investigate why the application was not using the expected security level, why my boolean comparisons were misleading, why some requests failed, and how to make sure the final report accurately represented what had happened.

I also learned that identifying a possible vulnerability and confirming one are two different things.

I wanted the scanner to reflect that distinction by recording evidence, tracking assessment status, and leaving findings open for manual validation.

This project is part of my ongoing cybersecurity learning and my effort to build practical experience relevant to Security Operations and vulnerability investigation.

**Built with Python | Tested with DVWA | Developed on Kali Linux**
