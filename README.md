## Custom Security Shell

## Overview

A custom-built terminal shell that supports system command execution while integrating cybersecurity-focused features such as PCAP analysis.

This project combines systems programming concepts with practical security tooling.

---

## Features

* Execute system commands
* Built-in commands (`cd`, `clear`, `load`, `analyze`, `info`)
* Dynamic prompt with current working directory
* Command history support
* PCAP file loading and analysis
* Basic threat detection (port scanning, suspicious ports)

---

## Key Concepts

* Command parsing and execution
* Process handling
* File and session management
* Network packet analysis
* Security tool development

---

## Tech Stack

* Python
* Linux
* Scapy
* prompt_toolkit
* colorama

---

## Installation

```bash
pip install -r requirements.txt
```

---

## Usage

```bash
python3 main.py
```

---

## Example

```bash
/home/user > load capture.pcap
/home/user (pcap loaded)> analyze
```

---

## Screenshots
Screenshots are under the "screenshots" directory


---

## Future Improvements

* Pipes and command chaining
* Output redirection
* Advanced packet inspection
* Modular architecture

---

## Purpose

This project demonstrates practical understanding of:

* Systems programming
* Shell design
* Cybersecurity tooling
* Network traffic analysis
