const RD_URL = 'https://rd-platform.sigenergy.com/'
const COOKIE_NAME = 'sigen-rd-platform-admin_sid'
const LOCAL_SESSION_API = 'http://127.0.0.1:18089/api/rd/session'
const PORTAL_TABS = 'https://sec-ops.sigenergy.com/*'
const ALARM_NAME = 'sync-rd-session'

let pendingSync = Promise.resolve()

function success(peopleCount) {
  const count = Number.isSafeInteger(peopleCount) && peopleCount >= 0 ? peopleCount : 0
  return { ok: true, message: `同步成功，已读取 ${count} 位项目成员` }
}

async function updateLocal(cookie) {
  try {
    const response = await fetch(LOCAL_SESSION_API, {
      method: cookie ? 'POST' : 'DELETE',
      ...(cookie && {
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cookie })
      }),
      credentials: 'omit',
      redirect: 'error',
      signal: AbortSignal.timeout(25_000)
    })
    const body = await response.json().catch(() => null)
    if (response.ok && body?.configured === Boolean(cookie)) {
      return cookie ? success(body.peopleCount) : { ok: false, message: 'RD 已退出登录，本机会话已清除' }
    }
    if (response.status === 401) return { ok: false, message: 'RD 会话已失效，请重新登录 RD' }
    return { ok: false, message: `本地后端返回 HTTP ${response.status}，请检查本机服务` }
  } catch {
    return { ok: false, message: '无法连接本地后端，请检查 127.0.0.1:18089' }
  }
}

async function syncPortal(cookie) {
  const tabs = await chrome.tabs.query({ url: PORTAL_TABS })
  if (!tabs.length) return { ok: false, message: '请打开线上平台并登录' }

  for (const tab of tabs) {
    if (tab.id == null) continue
    const result = await chrome.tabs.sendMessage(tab.id, { type: 'SYNC_PORTAL_RD_SESSION', cookie }, { frameId: 0 })
      .catch(() => null)
    if (result?.configured === true) return success(result.peopleCount)
    if (result?.unreachable) return { ok: false, message: '无法连接线上同步接口，请检查线上平台是否可访问' }
    if (Number.isInteger(result?.status)) {
      if (result.status === 401 && result.loginRequired) return { ok: false, message: '请先登录线上平台' }
      if (result.status === 401) return { ok: false, message: 'RD 会话已失效，请重新登录 RD' }
      if (result.status === 403) return { ok: false, message: '线上平台拒绝同步，请检查「问题提交」权限' }
      return { ok: false, message: `线上平台返回 HTTP ${result.status}，请稍后重试` }
    }
  }
  return { ok: false, message: '请刷新线上平台页面，再试一次' }
}

async function syncCookie(source) {
  let cookie
  try {
    cookie = await chrome.cookies.get({ url: RD_URL, name: COOKIE_NAME })
  } catch {
    const unavailable = { ok: false, message: '读取 RD 登录状态失败，请重试' }
    return saveStatus(source, unavailable, unavailable)
  }
  if (!cookie?.value) {
    const signedOut = { ok: false, message: '请先在 Chrome 登录 RD' }
    const local = source === 'cookie-removed' ? await updateLocal() : signedOut
    return saveStatus(source, local, signedOut)
  }

  const [local, portal] = await Promise.all([
    updateLocal(cookie.value),
    syncPortal(cookie.value).catch(() => ({ ok: false, message: '读取线上平台标签页失败，请重试' }))
  ])
  return saveStatus(source, local, portal)
}

async function saveStatus(source, local, portal) {
  const status = { source, syncedAt: new Date().toISOString(), local, portal }
  await chrome.storage.local.set({ rdSessionSyncStatus: status })
  return status
}

function queueSync(source) {
  pendingSync = pendingSync.catch(() => {}).then(() => syncCookie(source))
  return pendingSync
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(ALARM_NAME, { periodInMinutes: 1 })
  void queueSync('installed')
  void queueSMSSync('installed')
})

chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create(ALARM_NAME, { periodInMinutes: 1 })
  void queueSync('startup')
  void queueSMSSync('startup')
})

chrome.alarms.onAlarm.addListener(alarm => {
  if (alarm.name === ALARM_NAME) void queueSync('timer')
  if (alarm.name === ALARM_NAME) void queueSMSSync('timer')
})

chrome.cookies.onChanged.addListener(changeInfo => {
  const cookie = changeInfo.cookie
  if (cookie.name !== COOKIE_NAME || cookie.domain.replace(/^\./, '') !== new URL(RD_URL).hostname) return
  if (changeInfo.removed && changeInfo.cause === 'overwrite') return
  void queueSync(changeInfo.removed ? 'cookie-removed' : 'cookie-change')
})

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.url === chrome.runtime.getURL('popup.html') && message?.type === 'SYNC_SMS_COOKIE') {
    queueSMSSync('manual').then(sendResponse, () => sendResponse(null))
    return true
  }
  if (sender.url !== chrome.runtime.getURL('popup.html') || message?.type !== 'SYNC_RD_COOKIE') return false
  queueSync('manual').then(sendResponse, () => sendResponse(null))
  return true
})

const SMS_URL = 'https://sms.sigenergy.com/'
const SMS_DESTINATIONS = ['http://127.0.0.1:8787/*', 'https://sec-dast.sigenergy.com/*']
let pendingSMSSync = Promise.resolve()

function isSMSCookie(cookie) {
  return cookie.domain.replace(/^\./, '') === 'sms.sigenergy.com' &&
    cookie.name.startsWith('sigen_system_session') && !cookie.name.includes('oidc_state') &&
    cookie.secure && cookie.httpOnly
}

async function syncSMSDestination(pattern, session) {
  const tabs = await chrome.tabs.query({ url: pattern })
  if (!tabs.length) return { ok: false, message: '请打开此 DAST 平台并以管理员登录' }
  for (const tab of tabs) {
    if (tab.id == null) continue
    const result = await chrome.tabs.sendMessage(tab.id, { type: 'SYNC_DAST_SMS_SESSION', session }, { frameId: 0 }).catch(() => null)
    if (result) return result
  }
  return { ok: false, message: '请刷新 DAST 页面后重新同步' }
}

async function syncSMS(source) {
  try {
    const cookies = (await chrome.cookies.getAll({ url: SMS_URL })).filter(isSMSCookie).filter(cookie => cookie.value)
    const session = cookies.length ? {
      cookies: cookies.map(({ name, value }) => ({ name, value })), project_key: 'CSI',
      expires_at: new Date(Math.min(Date.now() + 12 * 3600_000, ...cookies.map(cookie => cookie.expirationDate ? cookie.expirationDate * 1000 : Infinity))).toISOString()
    } : null
    const [local, portal] = await Promise.all(SMS_DESTINATIONS.map(pattern => syncSMSDestination(pattern, session)))
    const status = { source, syncedAt: new Date().toISOString(), local, portal }
    // Store status only. Session values never enter extension storage.
    await chrome.storage.local.set({ smsSessionSyncStatus: status })
    return status
  } catch {
    const failed = { ok: false, message: '读取 SMS 会话失败，请检查扩展权限' }
    const status = { source, local: failed, portal: failed }
    await chrome.storage.local.set({ smsSessionSyncStatus: status })
    return status
  }
}

function queueSMSSync(source) {
  pendingSMSSync = pendingSMSSync.catch(() => {}).then(() => syncSMS(source))
  return pendingSMSSync
}

chrome.cookies.onChanged.addListener(({ cookie, removed, cause }) => {
  if (!isSMSCookie(cookie) || removed && cause === 'overwrite') return
  void queueSMSSync(removed ? 'cookie-removed' : 'cookie-change')
})
