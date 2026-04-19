// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Powered by WAB — Web Agent Bridge v2.5
// https://www.webagentbridge.com | @wab/sdk
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

const express = require('express');
const { wabShield, wabFairness } = require('../src/middleware');

const app = express();
app.use(express.json());

// Apply WAB Scam Shield to all routes
app.use(wabShield({ apiKey: process.env.WAB_API_KEY }));

// Route: Safe redirect
app.get('/redirect', (req, res) => {
  // WAB has already scanned req.query.url
  const scan = req.wabScan?.[0];
  res.json({ safe: true, scan, destination: req.query.url });
});

// Route: Platform comparison with fairness
app.get('/compare', wabFairness({ apiKey: process.env.WAB_API_KEY }), (req, res) => {
  res.json({
    platform: req.query.platform,
    fairness: req.wabFairness,
    powered_by: 'WAB — Web Agent Bridge | https://www.webagentbridge.com',
  });
});

app.listen(3000, () => console.log('WAB-protected server running on port 3000'));
