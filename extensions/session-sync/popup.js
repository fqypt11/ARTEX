const syncButton = document.querySelector('#sync')
const service = document.querySelector('#service')
const smsMode = () => service.value === 'sms'
const statusKey = () => smsMode() ? 'smsSessionSyncStatus' : 'rdSessionSyncStatus'

function renderDestination(id, status) {
  const box = document.querySelector(id)
  box.className = `status ${status ? (status.ok ? 'success' : 'error') : ''}`
  box.querySelector('p').textContent = status?.message || '等待同步'
}

function render(status) {
  renderDestination('#local-status', status?.local ?? (status?.message ? status : undefined))
  renderDestination('#portal-status', status?.portal)
}

async function loadStatus() {
  const data = await chrome.storage.local.get(statusKey())
  if (!syncButton.disabled) render(data[statusKey()])
}

syncButton.addEventListener('click', async () => {
  syncButton.disabled = true
  syncButton.textContent = '同步中…'
  try {
    const status = await chrome.runtime.sendMessage({ type: smsMode() ? 'SYNC_SMS_COOKIE' : 'SYNC_RD_COOKIE' })
    if (!status) throw new Error('同步状态不可用')
    render(status)
  } catch {
    const failed = { ok: false, message: '扩展未返回同步结果，请重试' }
    render({ local: failed, portal: failed })
  } finally {
    syncButton.disabled = false
    syncButton.textContent = '立即同步'
  }
})

chrome.storage.onChanged.addListener((changes, area) => {
  if (area === 'local' && changes[statusKey()] && !syncButton.disabled) {
    render(changes[statusKey()].newValue)
  }
})

document.querySelector('#open-rd').addEventListener('click', () => chrome.tabs.create({ url: smsMode() ? 'https://sms.sigenergy.com/' : 'https://rd-platform.sigenergy.com/#/issues/list' }))
document.querySelector('#open-local').addEventListener('click', () => chrome.tabs.create({ url: smsMode() ? 'http://127.0.0.1:8787/system/notify/' : 'http://127.0.0.1:5173/' }))
document.querySelector('#open-portal').addEventListener('click', () => chrome.tabs.create({ url: smsMode() ? 'https://sec-dast.sigenergy.com/system/notify/' : 'https://sec-ops.sigenergy.com/#/module/question-submit' }))

function selectService() {
  document.querySelector('#open-rd').textContent = smsMode() ? '打开 SMS' : '打开 RD'
  document.querySelector('#notice').textContent = smsMode()
    ? 'SMS 会话仅同步到已打开且以管理员登录的本机 DAST 和 sec-dast.sigenergy.com，保存在后端内存。'
    : 'RD 会话仅同步到本机后端和已登录的 sec-ops.sigenergy.com。'
  void loadStatus()
}
service.addEventListener('change', selectService)

selectService()
