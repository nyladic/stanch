const express = require('express');
const app = express();
app.get('/open', (req, res) => res.send('ok'));
app.post('/pay', requireAuth, (req, res) => res.send('ok'));
