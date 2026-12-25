const amplitude = require('@amplitude/analytics-node');

const key = process.env.AMPLITUDE_API_KEY;
if (!key) {
  console.error('[amplitude] AMPLITUDE_API_KEY is missing. Analytics is disabled.');
} else {
  amplitude.init(key, { serverZone: 'US' });
}

module.exports = key ? amplitude : null;
