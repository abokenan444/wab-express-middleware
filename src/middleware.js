// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Powered by WAB — Web Agent Bridge v2.5
// Fair browsing · Scam protection · Price intelligence
// https://www.webagentbridge.com | @wab/sdk
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

'use strict';

const { WABScamShield, WABFairness } = require('@wab/sdk');

/**
 * WAB Scam Shield middleware for Express.js
 * Scans query parameters and body URLs for threats.
 * 
 * @param {Object} options
 * @param {string} options.apiKey - WAB API key from webagentbridge.com/workspace
 * @param {string[]} [options.urlParams] - Query params to scan (default: ['url', 'redirect', 'href'])
 * @param {boolean} [options.blockOnWarning] - Block WARNING status too (default: false)
 */
function wabShield({ apiKey, urlParams = ['url', 'redirect', 'href', 'link'], blockOnWarning = false } = {}) {
  const shield = new WABScamShield({ apiKey });

  return async (req, res, next) => {
    const urlsToScan = [];

    // Collect URLs from query params
    for (const param of urlParams) {
      if (req.query[param]) urlsToScan.push(req.query[param]);
      if (req.body?.[param]) urlsToScan.push(req.body[param]);
    }

    if (urlsToScan.length === 0) return next();

    try {
      const results = await Promise.all(urlsToScan.map(url => shield.scan(url)));
      const blocked = results.find(r =>
        r.status === 'CRITICAL' || (blockOnWarning && r.status === 'WARNING')
      );

      if (blocked) {
        return res.status(403).json({
          error: 'WAB_BLOCKED',
          message: blocked.verdict,
          risk_score: blocked.risk_score,
          threats: blocked.threats,
          powered_by: 'WAB — Web Agent Bridge | https://www.webagentbridge.com',
        });
      }

      // Attach scan results to request for downstream use
      req.wabScan = results;
      next();
    } catch (err) {
      // Fail open — don't block on WAB errors
      console.error('WAB Shield error:', err.message);
      next();
    }
  };
}

/**
 * WAB Fairness middleware — adds fairness score to responses
 * for requests involving marketplace platforms.
 */
function wabFairness({ apiKey, platformParam = 'platform' } = {}) {
  const fairness = new WABFairness({ apiKey });

  return async (req, res, next) => {
    const platform = req.query[platformParam] || req.body?.[platformParam];
    if (!platform) return next();

    try {
      req.wabFairness = await fairness.check(platform);
    } catch (err) {
      console.error('WAB Fairness error:', err.message);
    }
    next();
  };
}

module.exports = { wabShield, wabFairness };
