import JSZip from 'jszip';

export async function downloadExtensionPackage(apiOrigin: string): Promise<void> {
  const zip = new JSZip();

  const manifest = {
    manifest_version: 3,
    name: 'Shieldmark Link Guard',
    version: '1.0.0',
    description: 'Check active browser URLs for phishing indicators and sync findings to your Shieldmark dashboard.',
    permissions: ['activeTab', 'storage'],
    host_permissions: [`${apiOrigin}/*`],
    action: {
      default_popup: 'popup.html',
      default_title: 'Shieldmark Link Guard',
    },
    background: {
      service_worker: 'background.js',
    },
  };

  const popupHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Shieldmark Link Guard</title>
  <link rel="stylesheet" href="popup.css" />
</head>
<body>
  <div class="container">
    <div class="brand">Shieldmark</div>
    <p class="subtitle">Inspect the current page URL for phishing risks.</p>
    <label for="token">Pairing Token</label>
    <input id="token" type="password" placeholder="sm_ext_..." />
    <button id="saveToken" class="secondary">Save Token</button>
    <div class="divider"></div>
    <div id="currentUrl" class="url-box">Loading active tab...</div>
    <button id="checkBtn" class="primary">Check Active URL</button>
    <div id="result" class="result hidden"></div>
  </div>
  <script src="popup.js"></script>
</body>
</html>`;

  const popupCss = `body {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  width: 320px;
  margin: 0;
  background: #ffffff;
  color: #0f172a;
}
.container { padding: 16px; }
.brand { font-size: 16px; font-weight: 700; margin-bottom: 4px; }
.subtitle { font-size: 12px; color: #475569; margin: 0 0 12px; }
label { display: block; font-size: 11px; font-weight: 600; color: #334155; margin-bottom: 4px; }
input { width: 100%; box-sizing: border-box; padding: 8px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 12px; margin-bottom: 8px; }
button { width: 100%; padding: 8px 12px; border-radius: 6px; border: none; font-size: 12px; font-weight: 600; cursor: pointer; }
button.primary { background: #1d4ed8; color: #ffffff; margin-top: 8px; }
button.secondary { background: #f1f5f9; color: #0f172a; }
.divider { height: 1px; background: #e2e8f0; margin: 12px 0; }
.url-box { font-family: monospace; font-size: 11px; color: #334155; background: #f8fafc; border: 1px solid #e2e8f0; padding: 8px; border-radius: 6px; word-break: break-all; }
.result { margin-top: 12px; padding: 10px; border-radius: 6px; border: 1px solid #e2e8f0; font-size: 12px; }
.result.hidden { display: none; }
.result.danger { border-color: #fecaca; background: #fef2f2; color: #991b1b; }
.result.warn { border-color: #fde68a; background: #fffbeb; color: #92400e; }
.result.safe { border-color: #bbf7d0; background: #f0fdf4; color: #166534; }`;

  const popupJs = `const API_ORIGIN = ${JSON.stringify(apiOrigin)};

async function init() {
  const tokenInput = document.getElementById('token');
  const urlEl = document.getElementById('currentUrl');
  const resultEl = document.getElementById('result');
  const stored = await chrome.storage.local.get(['shieldmarkToken']);
  if (stored.shieldmarkToken) tokenInput.value = stored.shieldmarkToken;

  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const activeUrl = tab?.url || '';
  urlEl.textContent = activeUrl || 'No web page detected';

  document.getElementById('saveToken').addEventListener('click', async () => {
    await chrome.storage.local.set({ shieldmarkToken: tokenInput.value.trim() });
    resultEl.className = 'result safe';
    resultEl.textContent = 'Pairing token saved locally.';
  });

  document.getElementById('checkBtn').addEventListener('click', async () => {
    const token = tokenInput.value.trim();
    if (!token) {
      resultEl.className = 'result warn';
      resultEl.textContent = 'Enter a pairing token from your Shieldmark dashboard first.';
      return;
    }
    if (!activeUrl.startsWith('http://') && !activeUrl.startsWith('https://')) {
      resultEl.className = 'result warn';
      resultEl.textContent = 'Only HTTP and HTTPS pages can be checked.';
      return;
    }
    resultEl.className = 'result';
    resultEl.textContent = 'Checking URL...';
    try {
      const response = await fetch(API_ORIGIN + '/api/extension/check', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Shieldmark-Token': token,
        },
        body: JSON.stringify({ url: activeUrl }),
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Check failed');
      const tone = data.verdict === 'malicious' ? 'danger' : data.verdict === 'suspicious' ? 'warn' : 'safe';
      resultEl.className = 'result ' + tone;
      resultEl.textContent = '';
      const heading = document.createElement('strong');
      heading.textContent = data.verdict.toUpperCase() + ' (' + data.riskScore + '/100)';
      const summary = document.createElement('div');
      summary.style.marginTop = '4px';
      summary.textContent = data.summary;
      resultEl.appendChild(heading);
      resultEl.appendChild(summary);
    } catch (err) {
      resultEl.className = 'result danger';
      resultEl.textContent = err.message || 'Unable to reach Shieldmark.';
    }
  });
}

document.addEventListener('DOMContentLoaded', init);`;

  const backgroundJs = `chrome.runtime.onInstalled.addListener(() => {
  console.log('Shieldmark Link Guard installed.');
});`;

  const readme = `Shieldmark Link Guard — Browser Extension (Manifest V3)

1. Open chrome://extensions (or edge://extensions) in your browser.
2. Enable "Developer mode" in the top right corner.
3. Click "Load unpacked" and select the extracted folder.
4. Open Shieldmark -> Browser Extension, create a pairing token, and paste it into the extension popup.
5. Click "Check Active URL" on any page to inspect it and log the result to your workspace.

Configured API endpoint: ${apiOrigin}/api/extension/check
`;

  zip.file('manifest.json', JSON.stringify(manifest, null, 2));
  zip.file('popup.html', popupHtml);
  zip.file('popup.css', popupCss);
  zip.file('popup.js', popupJs);
  zip.file('background.js', backgroundJs);
  zip.file('README.md', readme);

  const blob = await zip.generateAsync({ type: 'blob' });
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = objectUrl;
  link.download = 'shieldmark-extension.zip';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(objectUrl);
}
