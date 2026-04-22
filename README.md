# PhishGuard – Phishing Detection Tool

A complete frontend web application for detecting phishing attempts using HTML, CSS, and Vanilla JavaScript.

## Features

### 1. URL Analysis
- Detects IP-based URLs (e.g., `http://192.168.1.1/login`)
- Identifies excessive subdomains
- Flags suspicious TLDs (.xyz, .tk, .ml, .ga, .cf, .gq, .top, .bid, .click, .info, .biz)
- Detects domain misspellings (g00gle, faceb00k, amaz0n, paypall, etc.)

### 2. Email Content Analysis
- Scans for phishing keywords (urgent, verify, password, bank, account suspended, etc.)
- Categorizes threats (urgency, security, financial)
- Highlights suspicious content
- Provides detailed explanations

### 3. Risk Scoring
- Calculates risk score (0-100)
- Color-coded risk levels (Low/Medium/High)
- Animated risk meter

### 4. Security Tips
- Context-aware recommendations
- General cybersecurity best practices

## How to Use

1. **Open the application**: Double-click `index.html` or open it in your web browser
2. **Enter a URL**: Type or paste a suspicious URL in the URL field
3. **Enter Email Content**: Paste email text in the content area
4. **Click Analyze**: Press the "Analyze" button or hit Enter
5. **Review Results**: Check the risk score, detailed analysis, and safety tips

## Test Cases

### High Risk Examples

**URL:**
```
http://192.168.1.100/secure-login
http://secure-verify.account.g00gle.com/login
http://bank-update.xyz/verify
```

**Email Content:**
```
URGENT! Your account has been suspended due to suspicious activity. 
Please verify your identity immediately by clicking here and providing 
your password and bank details. This offer expires in 24 hours!

Congratulations! You have won a free prize. Claim now!
```

### Medium Risk Examples

**URL:**
```
http://verify.account-security.tk/login
```

**Email Content:**
```
Hello, we noticed unusual activity on your account. Please login to verify your identity.
```

### Low Risk Examples

**URL:**
```
https://www.google.com
https://www.amazon.com/products
```

**Email Content:**
```
Hi there! Just wanted to check in and see how you're doing. 
Let's catch up soon!
```

## File Structure

```
PhishGuard/
├── index.html      # Main HTML structure
├── style.css       # CSS styling (dark theme, responsive)
├── script.js       # JavaScript logic (modular architecture)
├── test.html       # Simple test page to verify JavaScript
└── README.md       # This file
```

## Technical Details

### JavaScript Modules

1. **URLAnalyzer** - Analyzes URLs for suspicious patterns
2. **EmailAnalyzer** - Scans email content for phishing indicators
3. **RiskCalculator** - Computes overall risk score
4. **UI** - Handles DOM manipulation and display
5. **SafetyTips** - Generates context-aware security recommendations

### Scoring System

- IP-based URL: +50 points
- Misspelled domain: +40 points
- Suspicious TLD: +30 points
- Excessive subdomains: +25 points
- Multiple phishing keywords: +15 points
- Urgency indicators: +20 points
- Each phishing keyword: +10 points

Risk Levels:
- 0-29: Low (Green)
- 30-69: Medium (Yellow)
- 70-100: High (Red)

## Browser Compatibility

Works in all modern browsers:
- Chrome
- Firefox
- Safari
- Edge

## Testing

If the main application doesn't work:

1. Open `test.html` in your browser
2. Check if all JavaScript modules load correctly
3. If tests fail, check browser console for errors (F12 → Console)
4. Ensure all files are in the same directory

## Troubleshooting

### Application not loading?
- Check browser console (F12) for JavaScript errors
- Ensure all three files (index.html, style.css, script.js) are in the same folder
- Try a different browser

### Results not showing?
- Make sure you entered some text in at least one field
- Click the "Analyze" button or press Enter
- Check if the results section appears below the input

### Styling issues?
- Ensure `style.css` is in the same directory as `index.html`
- Clear browser cache and reload (Ctrl+F5)

## Educational Purpose

This tool is designed to:
- Demonstrate how phishing detection systems work
- Educate users about common phishing techniques
- Help identify suspicious URLs and email content
- Promote cybersecurity awareness

**Note:** This is a client-side demonstration tool and should not be used as the sole method for phishing detection. Always verify suspicious communications through official channels.

## License

Educational use only. Feel free to modify and learn from this code.