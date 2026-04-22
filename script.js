// PhishGuard - Phishing Detection Tool
// Modular JavaScript functions for analyzing URLs and email content

// Configuration and Constants
const CONFIG = {
    // URL Analysis Patterns
    IP_PATTERN: /^(https?:\/\/)?(\d{1,3}\.){3}\d{1,3}/,
    EXCESSIVE_SUBDOMAINS: /(\w+\.)+/g,
    SUSPICIOUS_TLDS: ['\.tk', '\.ml', '\.ga', '\.cf', '\.gq', '\.xyz', '\.top', '\.bid', '\.click', '\.info', '\.biz'],
    DOMAIN_MISSPELLINGS: [
        { pattern: /g00gle/i, original: 'google' },
        { pattern: /faceb00k/i, original: 'facebook' },
        { pattern: /amaz0n/i, original: 'amazon' },
        { pattern: /paypall/i, original: 'paypal' },
        { pattern: /instagr4m/i, original: 'instagram' },
        { pattern: /twitt3r/i, original: 'twitter' },
        { pattern: /netfl1x/i, original: 'netflix' },
        { pattern: /y0utube/i, original: 'youtube' }
    ],
    
    // Email Analysis Patterns
    PHISHING_KEYWORDS: [
        'urgent', 'verify', 'password', 'bank', 'account suspended', 'security alert',
        'click here', 'immediately', 'confirm', 'suspicious activity', 'fraudulent',
        'compromised', 'login', 'reset', 'verify now', 'action required', 'limited time',
        'winner', 'congratulations', 'prize', 'claim', 'free', 'offer', 'limited offer',
        'act now', 'expires', 'deadline', 'warning', 'attention', 'important',
        'account locked', 'verify identity', 'suspicious login', 'unauthorized access'
    ],
    
    // Scoring Weights
    SCORES: {
        IP_URL: 50,
        EXCESSIVE_SUBDOMAINS: 25,
        SUSPICIOUS_TLD: 30,
        MISSPELLED_DOMAIN: 40,
        PHISHING_KEYWORD: 10,
        MULTIPLE_KEYWORDS: 15,
        URGENCY_KEYWORDS: 20
    }
};

// Utility Functions
const Utils = {
    // Clean and normalize text
    cleanText: (text) => {
        return text.toLowerCase().replace(/[^a-z0-9\s]/g, ' ').replace(/\s+/g, ' ').trim();
    },
    
    // Calculate percentage
    percentage: (part, total) => {
        return Math.round((part / total) * 100);
    },
    
    // Get current timestamp
    getTimestamp: () => {
        return new Date().toLocaleString();
    }
};

// URL Analysis Module
const URLAnalyzer = {
    analyze: (url) => {
        const results = {
            score: 0,
            issues: [],
            warnings: [],
            safe: [],
            domain: '',
            tld: ''
        };

        if (!url || url.trim() === '') {
            return results;
        }

        const cleanUrl = url.toLowerCase().trim();
        
        // Extract domain and TLD
        const domainMatch = cleanUrl.match(/https?:\/\/([^\/]+)/);
        if (domainMatch) {
            results.domain = domainMatch[1];
            const parts = results.domain.split('.');
            results.tld = parts.length > 1 ? '.' + parts[parts.length - 1] : '';
        }

        // 1. IP-based URL detection
        if (CONFIG.IP_PATTERN.test(cleanUrl)) {
            results.score += CONFIG.SCORES.IP_URL;
            results.issues.push({
                type: 'danger',
                text: `IP-based URL detected (${results.domain})`,
                explanation: 'Legitimate websites typically use domain names, not IP addresses.'
            });
        }

        // 2. Excessive subdomains detection
        const subdomainMatches = cleanUrl.match(CONFIG.EXCESSIVE_SUBDOMAINS);
        if (subdomainMatches && subdomainMatches.length > 3) {
            results.score += CONFIG.SCORES.EXCESSIVE_SUBDOMAINS;
            results.warnings.push({
                type: 'warning',
                text: `Excessive subdomains detected (${subdomainMatches.length})`,
                explanation: 'Too many subdomains can indicate a suspicious or obfuscated URL.'
            });
        }

        // 3. Suspicious TLD detection
        const suspiciousTLD = CONFIG.SUSPICIOUS_TLDS.find(tld => cleanUrl.includes(tld));
        if (suspiciousTLD) {
            results.score += CONFIG.SCORES.SUSPICIOUS_TLD;
            results.warnings.push({
                type: 'warning',
                text: `Suspicious top-level domain (${suspiciousTLD})`,
                explanation: 'This TLD is commonly used in phishing attacks.'
            });
        }

        // 4. Domain misspelling detection
        const misspelling = CONFIG.DOMAIN_MISSPELLINGS.find(m => m.pattern.test(cleanUrl));
        if (misspelling) {
            results.score += CONFIG.SCORES.MISSPELLED_DOMAIN;
            results.issues.push({
                type: 'danger',
                text: `Potential domain spoofing detected`,
                explanation: `Domain appears to mimic "${misspelling.original}" with suspicious characters.`
            });
        }

        // 5. Safe indicators
        if (!results.issues.length && !results.warnings.length) {
            results.safe.push({
                type: 'safe',
                text: 'URL appears to use standard format',
                explanation: 'No obvious suspicious patterns detected in URL structure.'
            });
        }

        return results;
    }
};

// Email Analysis Module
const EmailAnalyzer = {
    analyze: (content) => {
        const results = {
            score: 0,
            issues: [],
            warnings: [],
            safe: [],
            keywords: [],
            highlighted: content
        };

        if (!content || content.trim() === '') {
            return results;
        }

        const cleanContent = Utils.cleanText(content);
        const words = cleanContent.split(/\s+/);

        // Track keyword occurrences
        const keywordCounts = {};
        let urgencyKeywords = 0;

        // 1. Phishing keyword detection
        CONFIG.PHISHING_KEYWORDS.forEach(keyword => {
            const regex = new RegExp(`\\b${keyword.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'g');
            const matches = cleanContent.match(regex);
            if (matches) {
                const count = matches.length;
                keywordCounts[keyword] = count;
                results.keywords.push({ keyword, count });

                // Categorize keywords
                const urgencyWords = ['urgent', 'immediately', 'now', 'expires', 'deadline', 'limited time', 'act now'];
                const securityWords = ['verify', 'password', 'security', 'login', 'account', 'fraudulent', 'compromised'];
                const financialWords = ['bank', 'payment', 'money', 'prize', 'winner', 'free', 'offer'];

                if (urgencyWords.some(u => keyword.includes(u))) {
                    urgencyKeywords += count;
                    results.warnings.push({
                        type: 'warning',
                        text: `"${keyword}" (urgency language)`,
                        explanation: 'Phishing emails often use urgent language to pressure victims.'
                    });
                } else if (securityWords.some(s => keyword.includes(s))) {
                    results.warnings.push({
                        type: 'warning',
                        text: `"${keyword}" (security-related)`,
                        explanation: 'Be cautious of unsolicited security requests via email.'
                    });
                } else if (financialWords.some(f => keyword.includes(f))) {
                    results.issues.push({
                        type: 'danger',
                        text: `"${keyword}" (financial request)`,
                        explanation: 'Legitimate organizations rarely request financial information via email.'
                    });
                } else {
                    results.warnings.push({
                        type: 'warning',
                        text: `"${keyword}"`,
                        explanation: 'This keyword is commonly found in phishing attempts.'
                    });
                }
            }
        });

        // 2. Multiple keyword penalty
        if (results.keywords.length > 3) {
            results.score += CONFIG.SCORES.MULTIPLE_KEYWORDS;
            results.warnings.push({
                type: 'warning',
                text: `${results.keywords.length} suspicious keywords found`,
                explanation: 'Multiple suspicious keywords increase the likelihood of phishing.'
            });
        }

        // 3. Urgency keyword penalty
        if (urgencyKeywords > 2) {
            results.score += CONFIG.SCORES.URGENCY_KEYWORDS;
            results.issues.push({
                type: 'danger',
                text: `${urgencyKeywords} urgency indicators detected`,
                explanation: 'High frequency of urgent language is a strong phishing indicator.'
            });
        }

        // 4. Highlight suspicious content
        results.highlighted = EmailAnalyzer.highlightContent(content, results.keywords);

        // 5. Safe indicators
        if (results.keywords.length === 0) {
            results.safe.push({
                type: 'safe',
                text: 'No suspicious keywords detected',
                explanation: 'Email content does not contain common phishing indicators.'
            });
        }

        return results;
    },

    highlightContent: (content, keywords) => {
        let highlighted = content;
        
        // Sort keywords by length (longest first) to avoid partial highlighting conflicts
        const sortedKeywords = keywords
            .map(k => k.keyword)
            .sort((a, b) => b.length - a.length);

        sortedKeywords.forEach(keyword => {
            const regex = new RegExp(`(${keyword.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')})`, 'gi');
            highlighted = highlighted.replace(regex, '<span class="highlight danger">$1</span>');
        });

        return highlighted;
    }
};

// Risk Calculator Module
const RiskCalculator = {
    calculate: (urlScore, emailScore) => {
        // Combine scores with weights
        const totalScore = Math.min(100, Math.round((urlScore * 0.6) + (emailScore * 0.4)));
        
        // Determine risk level
        let level = 'Low';
        let colorClass = 'safe';
        
        if (totalScore >= 70) {
            level = 'High';
            colorClass = 'danger';
        } else if (totalScore >= 30) {
            level = 'Medium';
            colorClass = 'warning';
        }

        return {
            score: totalScore,
            level,
            colorClass
        };
    }
};

// UI Module
const UI = {
    // Update risk meter
    updateRiskMeter: (riskData) => {
        const indicator = document.getElementById('risk-indicator');
        const scoreValue = document.getElementById('risk-score-value');
        const riskLevel = document.getElementById('risk-level');
        
        // Update score value
        scoreValue.textContent = riskData.score;
        scoreValue.className = `risk-score-value ${riskData.colorClass}`;
        
        // Update risk level display
        riskLevel.textContent = riskData.level;
        riskLevel.className = `risk-level ${riskData.colorClass}`;
        riskLevel.style.backgroundColor = getComputedStyle(document.documentElement)
            .getPropertyValue(`--${riskData.colorClass}-color`)
            .trim();
        
        // Animate indicator
        const position = Math.min(100, Math.max(0, riskData.score));
        indicator.style.left = `${position}%`;
        
        // Update indicator color
        indicator.style.borderColor = getComputedStyle(document.documentElement)
            .getPropertyValue(`--${riskData.colorClass}-color`)
            .trim();
    },

    // Render analysis results
    renderResults: (urlResults, emailResults, riskData) => {
        const urlAnalysis = document.getElementById('url-analysis');
        const emailAnalysis = document.getElementById('email-analysis');
        const highlightedSection = document.getElementById('highlighted-section');
        const highlightedContent = document.getElementById('highlighted-content');
        const safetyTips = document.getElementById('safety-tips');

        // Render URL analysis
        urlAnalysis.innerHTML = '';
        if (urlResults.issues.length > 0) {
            urlResults.issues.forEach(issue => {
                urlAnalysis.appendChild(UI.createAnalysisItem(issue));
            });
        }
        if (urlResults.warnings.length > 0) {
            urlResults.warnings.forEach(warning => {
                urlAnalysis.appendChild(UI.createAnalysisItem(warning));
            });
        }
        if (urlResults.safe.length > 0) {
            urlResults.safe.forEach(safe => {
                urlAnalysis.appendChild(UI.createAnalysisItem(safe));
            });
        }

        // Render Email analysis
        emailAnalysis.innerHTML = '';
        if (emailResults.issues.length > 0) {
            emailResults.issues.forEach(issue => {
                emailAnalysis.appendChild(UI.createAnalysisItem(issue));
            });
        }
        if (emailResults.warnings.length > 0) {
            emailResults.warnings.forEach(warning => {
                emailAnalysis.appendChild(UI.createAnalysisItem(warning));
            });
        }
        if (emailResults.safe.length > 0) {
            emailResults.safe.forEach(safe => {
                emailAnalysis.appendChild(UI.createAnalysisItem(safe));
            });
        }

        // Show highlighted content if there are keywords
        if (emailResults.keywords.length > 0) {
            highlightedSection.classList.remove('hidden');
            highlightedContent.innerHTML = emailResults.highlighted;
        } else {
            highlightedSection.classList.add('hidden');
        }

        // Generate and display safety tips
        const tips = SafetyTips.generate(urlResults, emailResults, riskData);
        safetyTips.innerHTML = tips.map(tip => `<li>${tip}</li>`).join('');
    },

    // Create analysis item element
    createAnalysisItem: (item) => {
        const div = document.createElement('div');
        div.className = 'analysis-item';
        
        const icon = document.createElement('div');
        icon.className = `analysis-icon ${item.type}`;
        icon.textContent = item.type === 'danger' ? '⚠️' : item.type === 'warning' ? '⚠️' : '✅';
        
        const text = document.createElement('div');
        text.className = 'analysis-text';
        text.innerHTML = `<strong>${item.text}</strong>${item.explanation}`;
        
        div.appendChild(icon);
        div.appendChild(text);
        
        return div;
    },

    // Show/hide results section
    toggleResults: (show) => {
        const resultsSection = document.getElementById('results-section');
        if (show) {
            resultsSection.classList.remove('hidden');
            resultsSection.style.display = 'block';
        } else {
            resultsSection.classList.add('hidden');
            resultsSection.style.display = 'none';
        }
    },

    // Show loading state
    setLoading: (loading) => {
        const btn = document.getElementById('analyze-btn');
        if (loading) {
            btn.classList.add('loading');
            btn.disabled = true;
        } else {
            btn.classList.remove('loading');
            btn.disabled = false;
        }
    }
};

// Safety Tips Module
const SafetyTips = {
    generate: (urlResults, emailResults, riskData) => {
        const tips = [];
        
        // General tips based on risk level
        if (riskData.level === 'High') {
            tips.push('🚨 This appears to be a high-risk phishing attempt. Do not click any links or provide any information.');
            tips.push('🔒 Immediately report this email to your IT security team or email provider.');
        }
        
        if (riskData.level === 'Medium') {
            tips.push('⚠️ Exercise extreme caution. Verify the sender through independent channels before taking any action.');
        }

        // URL-specific tips
        if (urlResults.issues.length > 0 || urlResults.warnings.length > 0) {
            tips.push('🌐 Always check the URL carefully before clicking. Look for misspellings or unusual domains.');
            tips.push('🔒 Use HTTPS and verify the certificate is valid for the legitimate organization.');
            tips.push('🔍 Hover over links to see the actual destination URL before clicking.');
        }

        // Email-specific tips
        if (emailResults.keywords.length > 0) {
            tips.push('📧 Be suspicious of emails requesting personal information, passwords, or financial details.');
            tips.push('⏰ Ignore pressure tactics. Legitimate organizations give you time to verify requests.');
            tips.push('📞 When in doubt, contact the organization directly using official contact information.');
        }

        // General security tips
        tips.push('🛡️ Keep your antivirus software and operating system updated.');
        tips.push('📚 Stay informed about the latest phishing techniques and security best practices.');
        tips.push('🔒 Use strong, unique passwords and enable two-factor authentication where possible.');

        // Tips based on specific findings
        if (urlResults.issues.some(i => i.text.includes('IP-based'))) {
            tips.push('🌐 Be extra cautious with IP-based URLs. They are rarely used by legitimate services.');
        }

        if (emailResults.issues.some(i => i.text.includes('urgent') || i.text.includes('immediately'))) {
            tips.push('⏰ Urgency is a common phishing tactic. Take time to verify before acting.');
        }

        // Default tips if no specific issues
        if (tips.length === 0) {
            tips.push('✅ No obvious phishing indicators detected, but always remain vigilant.');
            tips.push('🔍 Double-check sender information and be cautious with unexpected requests.');
        }

        return tips;
    }
};

// Main Application Logic
const PhishGuard = {
    init: () => {
        const analyzeBtn = document.getElementById('analyze-btn');
        const urlInput = document.getElementById('url-input');
        const emailContent = document.getElementById('email-content');

        // Event listeners
        analyzeBtn.addEventListener('click', () => PhishGuard.analyze());
        
        // Allow Enter key to trigger analysis
        urlInput.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') PhishGuard.analyze();
        });
        
        emailContent.addEventListener('keypress', (e) => {
            if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) PhishGuard.analyze();
        });

        // Initial state
        UI.toggleResults(false);
    },

    analyze: () => {
        const urlInput = document.getElementById('url-input').value.trim();
        const emailContent = document.getElementById('email-content').value.trim();

        // Validation
        if (!urlInput && !emailContent) {
            alert('Please enter a URL, email content, or both for analysis.');
            return;
        }

        // Show loading state
        UI.setLoading(true);

        // Simulate processing delay for better UX
        setTimeout(() => {
            try {
                // Analyze URL
                const urlResults = URLAnalyzer.analyze(urlInput);
                
                // Analyze Email
                const emailResults = EmailAnalyzer.analyze(emailContent);
                
                // Calculate Risk
                const riskData = RiskCalculator.calculate(urlResults.score, emailResults.score);
                
                // Update UI
                UI.updateRiskMeter(riskData);
                UI.renderResults(urlResults, emailResults, riskData);
                UI.toggleResults(true);
                
                // Log analysis (for educational purposes)
                console.log('PhishGuard Analysis Complete:', {
                    timestamp: Utils.getTimestamp(),
                    url: urlInput || 'N/A',
                    emailLength: emailContent.length,
                    urlScore: urlResults.score,
                    emailScore: emailResults.score,
                    totalRisk: riskData.score,
                    riskLevel: riskData.level
                });

            } catch (error) {
                console.error('Analysis Error:', error);
                alert('An error occurred during analysis. Please try again.');
            } finally {
                UI.setLoading(false);
            }
        }, 500);
    }
};

// Initialize application when DOM is loaded
document.addEventListener('DOMContentLoaded', PhishGuard.init);