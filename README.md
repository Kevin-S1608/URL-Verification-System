# 🔐 URL Verification System

An AI-based URL verification system that analyzes website URLs and identifies potentially suspicious patterns using multiple security features.

## 🎯 Project Overview

The URL Verification System is designed to analyze a given URL and generate a risk score based on different characteristics of the URL.

The system helps users understand whether a URL appears:

- ✨ 🟢 Safe
- ✨ 🟡 Suspicious
- ✨ 🔴 High Risk

> **Note:** The risk score is a heuristic indicator and does not guarantee that a website is safe or malicious.

## 🚀 Features

- ✨ 🔒 HTTPS verification
- ✨ 🌐 IP address detection
- ✨ 🔑 Suspicious keyword detection
- ✨ 📏 URL length analysis
- ✨ 🧩 Subdomain analysis
- ✨ 🔣 Special-character analysis
- ✨ 🌍 Domain length analysis
- ✨ 🔢 Digit analysis in domains
- ✨ ➖ Hyphen analysis
- 📊 Risk score generation
- ✨ 🟢🟡🔴 Risk classification
- ✨ 🐼 CSV result storage using Pandas

## 🛠️ Technologies Used

- ✨ Python
- ✨ Pandas
- ✨ NumPy
- ✨ URL Parsing
- ✨ IP Address Analysis
- ✨ CSV Data Storage

## ⚙️ How It Works

```text
User enters URL
       ↓
URL validation
       ↓
Feature extraction
       ↓
Security analysis
       ↓
Risk score calculation
       ↓
Risk classification
       ↓
Result saved to CSV
