const PORTAL_ORIGIN = 'https://sec-ops.sigenergy.com'
const SESSION_API = `${PORTAL_ORIGIN}/api/rd/session`
const MODULE_URL = `${PORTAL_ORIGIN}/question-submit/`

async function syncPortalSession(cookie) {
  const requestOptions = {
    cache: 'no-store',
    credentials: 'same-origin',
    mode: 'same-origin',
    // The gateway routes /api requests to modules using the same-origin referrer.
    referrer: MODULE_URL,
    referrerPolicy: 'same-origin',
    redirect: 'error',
    signal: AbortSignal.timeout(25_000)
  }
  const access = await fetch(SESSION_API, requestOptions)
  const session = await access.json().catch(() => null)
  if (!access.ok || typeof session?.configured !== 'boolean') {
    return { status: access.status, loginRequired: access.status === 401 }
  }

  const response = await fetch(SESSION_API, {
    ...requestOptions,
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ cookie })
  })
  const body = await response.json().catch(() => null)
  if (response.ok && body?.configured === true) {
    return { configured: true, peopleCount: body.peopleCount }
  }
  return { status: response.status, loginRequired: response.status === 401 && typeof body?.login === 'string' }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (location.origin !== PORTAL_ORIGIN || sender.id !== chrome.runtime.id ||
      message?.type !== 'SYNC_PORTAL_RD_SESSION' || typeof message.cookie !== 'string' || !message.cookie) {
    return false
  }
  syncPortalSession(message.cookie).then(sendResponse, () => sendResponse({ unreachable: true }))
  return true
})
