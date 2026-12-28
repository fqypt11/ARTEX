const DAST_ORIGINS = new Set(['https://sec-dast.sigenergy.com', 'http://127.0.0.1:8787'])

async function syncDASTSession(session) {
  const options = {
    credentials: 'same-origin', mode: 'same-origin', cache: 'no-store',
    redirect: 'error', signal: AbortSignal.timeout(25_000)
  }
  const access = await fetch('/api/auth/me', options)
  const auth = await access.json().catch(() => null)
  if (!access.ok || !auth?.authenticated) return { ok: false, message: '请先登录此 DAST 平台' }
  if (auth.user?.role !== 'admin') return { ok: false, message: '需要 DAST 管理员权限' }
  const response = await fetch('/api/sms/session', {
    ...options,
    method: session ? 'POST' : 'DELETE',
    headers: { 'Content-Type': 'application/json', 'X-ARTEX-CSRF': auth.csrf_token || '' },
    ...(session && { body: JSON.stringify(session) })
  })
  const body = await response.json().catch(() => null)
  if (response.ok && body?.configured === Boolean(session)) {
    return session
      ? { ok: true, message: body.importing ? '会话已同步，正在核对问题关联' : `同步成功，已关联 ${body.matched || 0} 个问题` }
      : { ok: false, message: 'SMS 已退出登录，DAST 会话已清除' }
  }
  if (response.status === 401) return { ok: false, message: '登录会话失效，请重新登录后同步' }
  if (response.status === 403) return { ok: false, message: '同步被拒绝，请刷新 DAST 并确认管理员权限' }
  return { ok: false, message: `同步失败 HTTP ${response.status}` }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!DAST_ORIGINS.has(location.origin) || sender.id !== chrome.runtime.id ||
      sender.tab || message?.type !== 'SYNC_DAST_SMS_SESSION') return false
  syncDASTSession(message.session).then(sendResponse, () => sendResponse({ ok: false, message: '无法连接 DAST 同步接口，请刷新页面' }))
  return true
})
