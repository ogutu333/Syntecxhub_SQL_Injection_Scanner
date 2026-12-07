## Development Challenges and How I Resolved Them

This project involved quite a bit of troubleshooting. Some of the most useful improvements came from investigating why the scanner was producing unexpected results instead of immediately changing the code until it appeared to work.

### 1. DVWA was not using the expected security level

**What happened**

The scanner initially returned zero findings. When I inspected the HTTP response, I found PHP warnings, including:

```text
Undefined array key "user_token"
```

**Why it happened**

DVWA uses CSRF tokens when changing its security settings. My initial implementation attempted to change the security level without correctly retrieving and submitting the required token.

The security-level change therefore did not happen as expected.

**How I resolved it**

I updated the authentication workflow to retrieve the CSRF token from the security page and submit it with a POST request.

I also added a verification step to confirm that DVWA actually reported its security level as Low.

This was a useful reminder that a successful HTTP request does not always mean the intended application action was successful. The response needs to be checked.

### 2. The first boolean-based payloads did not produce the expected results

**What happened**

My initial boolean tests did not produce the expected difference between TRUE and FALSE responses.

**Why it happened**

The DVWA query handled the parameter as a quoted string. My original inputs did not account for the way the application constructed the SQL query.

**How I resolved it**

I adjusted the test inputs to match the query structure observed in the local DVWA lab.

I then checked the actual response content to make sure the conditions were producing the expected database behaviour.

This helped me understand why the structure of the original SQL query matters when evaluating test results.

### 3. Comparing the full HTML response produced misleading differences

**What happened**

The baseline and TRUE responses appeared different, even though they returned the same database record.

**Why it happened**

The response included the submitted ID. The displayed ID could change because it reflected the input sent by the scanner, not necessarily the database record returned by the application.

Comparing the entire HTML response therefore introduced differences that were not useful for boolean-based detection.

**How I resolved it**

I updated `response_analyzer.py` to extract the relevant content from the `<pre>` section and ignore the displayed `ID:` line.

The detector now compares the returned database fields.

This made the comparison more meaningful for the DVWA response structure.

### 4. Not every error-based payload triggered a database error

**What happened**

One of the test inputs triggered a visible SQL syntax error, while other inputs did not.

**Why it happened**

Different inputs are processed differently by the application's query. A payload that looks malformed does not necessarily produce a visible database error.

**How I resolved it**

I examined the responses and identified the SQL error signature that appeared during the relevant test.

I also improved the detection logic to compare the baseline response with the tested response, rather than treating any matching signature as new evidence.

This reduced the risk of attributing an existing response message to a test input.

### 5. Authentication failed when environment variables were missing

**What happened**

I received:

```text
RuntimeError: Set DVWA_USERNAME and DVWA_PASSWORD environment variables first.
```

**Why it happened**

The scanner reads its credentials from environment variables. Those variables had not been set in the active terminal session.

Environment variables exported in one terminal session are not automatically available in every new session.

**How I resolved it**

I exported the credentials again:

```bash
export DVWA_USERNAME="admin"
export DVWA_PASSWORD="password"
```

The scanner was then able to authenticate.

### 6. Python reported a syntax error in the scan results dictionary

**What happened**

While updating `scanner.py` to return the overall scan status and parameter-level results, Python reported:

```text
SyntaxError: invalid syntax
```

The error pointed to the `parameter_results` entry in the return dictionary.

**Why it happened**

The return dictionary had malformed syntax after the new fields were added. Python could not parse the file, so the scanner could not run.

**How I resolved it**

I corrected the dictionary structure and checked that the return values were properly separated and enclosed.

I then reran the scanner tests to make sure the updated function behaved as expected.

### 7. A failed request could make the assessment misleading

**What happened**

I realised that a scan could encounter a failed request but still successfully perform other checks.

For example, a failed baseline request prevents meaningful comparison. However, a failed error-based request does not necessarily prevent a separate boolean-based check from producing useful evidence.

**Why it mattered**

Without clear status tracking, someone reviewing the report might assume that every check had completed successfully.

That would be misleading from an investigation perspective.

**How I resolved it**

I added parameter-level assessment statuses:

- `Completed`
- `Incomplete`
- `Failed`

A failed baseline request marks the parameter assessment as Failed.

If another request fails, the scanner records the error and marks the assessment as Incomplete, while allowing independent checks to continue where possible.

This means a finding can still be recorded while the report makes it clear that part of the assessment was unsuccessful.

### 8. An empty parameter list needed to be handled

**What happened**

I identified that the scanner could be configured with no parameters to assess.

**Why it mattered**

There would be nothing to scan, so continuing with authentication and execution would not be useful.

**How I resolved it**

I added a validation check that stops execution when the parameter list is empty:

```python
if not self.parameters:
    raise ValueError(
        "At least one parameter must be configured for scanning."
    )
```

The scanner now provides a clear error instead of proceeding with an empty assessment.

### 9. Git showed generated reports and logs as modified

**What happened**

After running the scanner, Git showed changes to:

```text
logs/scan.log
reports/findings.json
```

I also found an unexpected empty file named `assert`.

**Why it happened**

The scanner updates its log and report files every time it runs.

Although these files had patterns in `.gitignore`, they had already been tracked by Git. Git does not stop tracking an existing file simply because it is added to `.gitignore`.

The `assert` file was an unrelated, empty file created during terminal work.

**How I resolved it**

I restored the tracked log and report files to their committed versions before staging the intended source-code changes.

I also removed the empty `assert` file and checked the Git status to make sure I was committing the correct files.

This was a useful Git lesson: `.gitignore` prevents untracked files from being added automatically, but it does not untrack files that are already in the repository.