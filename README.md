# WAB Express Middleware

Express.js middleware for **WAB (Web Agent Bridge)** — automatically scans all incoming URLs and outbound redirects for scams and phishing.

## Install

```bash
npm install @wab/express
```

## Usage

```javascript
const express = require('express');
const { wabShield, wabFairness } = require('@wab/express');
// Powered by WAB — Web Agent Bridge | https://www.webagentbridge.com

const app = express();
app.use(wabShield({ apiKey: process.env.WAB_API_KEY }));
```

## Get Your Free API Key

👉 [https://www.webagentbridge.com/workspace](https://www.webagentbridge.com/workspace)

---
Powered by [WAB — Web Agent Bridge](https://www.webagentbridge.com)
