# CyberSentinel-AI

**A Python-based cybersecurity monitoring and incident-response
simulation project**

CyberSentinel-AI is a learning and portfolio project that demonstrates a
basic security-alert workflow. It processes a simulated security event,
assigns a severity level, identifies the source IP address, and displays
a suggested response.

> **Important:** The response shown by this project is simulated. The
> current project output indicates `Status: SIMULATED`; it should not be
> presented as a production intrusion-detection or automated
> network-quarantine system.

## Example project output

The project has produced the following example result:

``` text
Severity: CRITICAL
Source IP: 192.168.1.100
Response: Connection quarantine
Status: SIMULATED
```

This means the example event was labelled **CRITICAL**, associated with
the example source IP `192.168.1.100`, and given the simulated response
`Connection quarantine`. No real network connection was quarantined by
this output.

## Project purpose

The project was created to practise and demonstrate cybersecurity
concepts alongside Python and data-analysis skills. Its current
demonstrated workflow includes:

-   Displaying a security event's severity.
-   Identifying and displaying the event's source IP address.
-   Showing a proposed response to the event.
-   Clearly marking the response as simulated.

## Technologies

The project environment has used:

-   Python
-   pandas
-   NumPy
-   scikit-learn
-   Matplotlib
-   Jupyter Notebook

Installed versions recorded during setup:

  Package          Version
  -------------- ---------
  pandas             3.0.5
  NumPy              2.5.3
  scikit-learn       1.9.0
  Matplotlib        3.11.1
  Jupyter            1.1.1

Package versions may differ if the environment is recreated later.

## Setup

### 1. Clone the repository

``` bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd CyberSentinel-AI
```

Replace `YOUR_GITHUB_REPOSITORY_URL` with the URL of your GitHub
repository.

### 2. Create and activate a virtual environment

**Windows PowerShell:**

``` powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, use Command Prompt:

``` bat
venv\Scripts\activate.bat
```

### 3. Install dependencies

``` bash
python -m pip install pandas numpy scikit-learn matplotlib jupyter
```

### 4. Run the project

Run the Python entry-point file included in your repository. For
example, if your main file is named `main.py`:

``` bash
python main.py
```

If your entry-point file has a different name, use that filename
instead.

## Project status and scope

This README documents the behaviour confirmed by the project's recorded
output. It does not claim that the project currently performs live
packet inspection, real-time threat detection, production
machine-learning classification, or actual firewall/network isolation.

Future development could include:

-   Loading and validating a labelled security-event dataset.
-   Adding documented feature extraction and model evaluation, if a
    machine-learning model is implemented.
-   Recording alerts in structured log files.
-   Adding tests and clearer error handling.
-   Integrating with a controlled lab environment for safe response
    demonstrations.

These are possible extensions, not features claimed to be completed in
the current version.

## Learning outcomes

This project provides practical experience with Python project setup,
common data-science libraries, security-event terminology, severity
reporting, and documenting a simulated incident-response workflow.

## Disclaimer

CyberSentinel-AI is an educational project. Use only with systems, data,
and networks that you own or are explicitly authorised to test. The
simulated response must not be treated as evidence that a real security
action has taken place.

## Author

**Fatima Hameed**

Computer Engineering \| Cybersecurity \| Python \| Data Science \|
Machine Learning
