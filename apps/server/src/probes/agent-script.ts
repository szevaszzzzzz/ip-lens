import { AI_SERVICE_PAGES, CHATGPT_REGION_TRACE_URL, GEMINI_REGION_PATTERN } from '@ip-lens/shared';

export function generateAgentScript(baseUrl: string): string {
  const safeBase = baseUrl.replace(/\/+$/, '');
  return `#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# IP-Lens VPS 一键探针（AI 网页、流媒体和 TCP 25 端口）
# 上报目标: ${safeBase}
# 用法: curl -sL "${safeBase}/agent.sh" | bash
# 自定义标签: LABEL="My-VPS-CA" curl -sL "${safeBase}/agent.sh" | bash
# ==============================================================================

SERVER_URL="${safeBase}"
LABEL="\${LABEL:-\$(hostname 2>/dev/null || echo 'VPS')}"
UA="Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"

echo ""
echo "⚡ IP-Lens VPS 探针启动中 (Label: \${LABEL})..."

IP_ADDR="\$(curl -4 -sS --max-time 5 "\${SERVER_URL}/api/echo" | sed -n 's/.*"ip":"\\([^"]*\\)".*/\\1/p' || true)"
if [ -z "\$IP_ADDR" ]; then
  IP_ADDR="\$(curl -sS --max-time 5 https://api.ipify.org || true)"
fi
echo "   检测到出口 IP: \${IP_ADDR:-auto}"

json_escape() {
  printf '%s' "\$1" | sed 's/\\\\/\\\\\\\\/g; s/"/\\\\"/g'
}

UNLOCK_ITEMS=""
add_unlock() {
  local id="\$1" name="\$2" cat="\$3" status="\$4" region="\$5" detail="\$6"
  local reg_json="null"
  if [ -n "\$region" ]; then reg_json="\"\$(json_escape "\$region")\""; fi
  local item="{\"id\":\"\${id}\",\"name\":\"\${name}\",\"category\":\"\${cat}\",\"status\":\"\${status}\",\"region\":\${reg_json},\"detail\":\"\$(json_escape "\$detail")\",\"latencyMs\":null,\"mode\":\"agent\"}"
  if [ -n "\$UNLOCK_ITEMS" ]; then UNLOCK_ITEMS="\${UNLOCK_ITEMS},\${item}"; else UNLOCK_ITEMS="\${item}"; fi
  printf "   [%-11s] %s\\n" "\$name" "\$detail"
}

echo "🔍 正在探测 AI 与流媒体服务..."

# 1. ChatGPT
trace_region() {
  curl -fsS --max-time 6 "\$1" | sed -n 's/^loc=\\([A-Z][A-Z]\\)$/\\1/p' || true
}
CG_LOC="\$(trace_region "${CHATGPT_REGION_TRACE_URL}")"
CG_CODE="\$(curl -sS -o /dev/null -w '%{http_code}' --max-time 6 -A "\$UA" "https://ios.chat.openai.com/" || echo 000)"
if [ "\$CG_CODE" = "403" ] || [ "\$CG_CODE" = "000" ]; then
  add_unlock "chatgpt" "ChatGPT" "ai" "blocked" "\$CG_LOC" "屏蔽"
else
  add_unlock "chatgpt" "ChatGPT" "ai" "unlocked" "\$CG_LOC" "解锁\${CG_LOC:+ · \$CG_LOC}"
fi

# Claude, Gemini, Codex public pages
record_ai_page() {
  case "\$3" in
    2??) add_unlock "\$1" "\$2" "ai" "reachable" "\$4" "网页可达" ;;
    000) add_unlock "\$1" "\$2" "ai" "unreachable" "\$4" "不可达 / 超时" ;;
    *) add_unlock "\$1" "\$2" "ai" "unknown" "\$4" "HTTP \$3" ;;
  esac
}

probe_ai_page() {
  local code
  code="\$(curl -sS -L -o /dev/null -w '%{http_code}' --max-time 6 -A "\$UA" "\$3")" || code=000
  record_ai_page "\$1" "\$2" "\$code" "\$4"
}

probe_gemini_page() {
  local response code=000 region=''
  local pattern='${GEMINI_REGION_PATTERN}'
  if response="\$(curl -sS -L --compressed -w '%{http_code}' --max-time 15 -A "\$UA" "\$1")"; then
    code="\${response: -3}"
    if [[ "\$code" == 2?? && "\$response" =~ \$pattern ]]; then
      region="\${BASH_REMATCH[1]}"
    fi
  fi
  record_ai_page "gemini" "Gemini" "\$code" "\$region"
}

${AI_SERVICE_PAGES.map(({ id, name, url, regionUrl }) => {
    if (id === 'gemini') return `probe_gemini_page "${url}"`;
    const region = regionUrl === CHATGPT_REGION_TRACE_URL
      ? '$CG_LOC'
      : regionUrl ? `$(trace_region "${regionUrl}")` : '';
    return `probe_ai_page "${id}" "${name}" "${url}" "${region}"`;
  }).join('\n')}

# 3. DisneyPlus
DP_HDR="\$(curl -sSI --max-time 6 -A "\$UA" "https://www.disneyplus.com/" || true)"
if printf '%s' "\$DP_HDR" | grep -qiE "unavailable|HTTP/.* 403"; then
  add_unlock "disneyplus" "DisneyPlus" "streaming" "blocked" "" "屏蔽"
elif [ -z "\$DP_HDR" ]; then
  add_unlock "disneyplus" "DisneyPlus" "streaming" "blocked" "" "屏蔽"
else
  add_unlock "disneyplus" "DisneyPlus" "streaming" "unlocked" "" "解锁"
fi

# 5. Netflix
NF_NONORIG="\$(curl -sS -D - -o /dev/null --max-time 6 -A "\$UA" "https://www.netflix.com/title/70143836" || true)"
NF_CODE="\$(printf '%s' "\$NF_NONORIG" | awk 'NR==1{print \$2}')"
NF_LOC="\$(printf '%s' "\$NF_NONORIG" | grep -i '^x-originating-url:' | sed -n 's/.*netflix.com\\/\\([a-zA-Z][a-zA-Z]\\)-.*/\\1/p' | tr '[:lower:]' '[:upper:]' | head -n1)"
if [ "\$NF_CODE" = "200" ]; then
  add_unlock "netflix" "Netflix" "streaming" "unlocked" "\$NF_LOC" "解锁\${NF_LOC:+ · \$NF_LOC}"
else
  NF_ORIG="\$(curl -sS -o /dev/null -w '%{http_code}' --max-time 6 -A "\$UA" "https://www.netflix.com/title/80018499" || echo 000)"
  if [ "\$NF_ORIG" = "200" ]; then
    add_unlock "netflix" "Netflix" "streaming" "originals_only" "\$NF_LOC" "仅自制剧"
  else
    add_unlock "netflix" "Netflix" "streaming" "blocked" "" "屏蔽"
  fi
fi

# 6. PrimeVideo
PV_BODY="\$(curl -sS -L --max-time 6 -A "\$UA" "https://www.primevideo.com/" || true)"
PV_LOC="\$(printf '%s' "\$PV_BODY" | sed -n 's/.*"currentTerritory":"\\([A-Z][A-Z]\\)".*/\\1/p' | head -n1)"
if [ -n "\$PV_LOC" ] && ! printf '%s' "\$PV_BODY" | grep -q "isGeoBlocked"; then
  add_unlock "primevideo" "PrimeVideo" "streaming" "unlocked" "\$PV_LOC" "解锁 · \$PV_LOC"
else
  add_unlock "primevideo" "PrimeVideo" "streaming" "blocked" "" "屏蔽"
fi

# 7. Reddit
RD_CODE="\$(curl -sS -o /dev/null -w '%{http_code}' --max-time 6 -A "\$UA" "https://www.reddit.com/" || echo 000)"
if [ "\$RD_CODE" = "200" ] || [ "\$RD_CODE" = "301" ] || [ "\$RD_CODE" = "302" ]; then
  add_unlock "reddit" "Reddit" "social" "unlocked" "" "解锁"
else
  add_unlock "reddit" "Reddit" "social" "blocked" "" "屏蔽"
fi

# 8. TikTok
TT_BODY="\$(curl -sS -L --max-time 6 -A "\$UA" "https://www.tiktok.com/" || true)"
TT_LOC="\$(printf '%s' "\$TT_BODY" | sed -n 's/.*"region":"\\([A-Z][A-Z]\\)".*/\\1/p' | head -n1)"
if [ -n "\$TT_LOC" ]; then
  add_unlock "tiktok" "TikTok" "social" "unlocked" "\$TT_LOC" "解锁 · \$TT_LOC"
else
  add_unlock "tiktok" "TikTok" "social" "blocked" "" "屏蔽"
fi

# 9. YouTube
YT_BODY="\$(curl -sS -L --max-time 6 -A "\$UA" "https://www.youtube.com/premium" || true)"
YT_LOC="\$(printf '%s' "\$YT_BODY" | sed -n 's/.*"INNERTUBE_CONTEXT_GL":"\\([A-Z][A-Z]\\)".*/\\1/p' | head -n1)"
if [ -n "\$YT_LOC" ] && ! printf '%s' "\$YT_BODY" | grep -q "YouTube Premium is not available"; then
  add_unlock "youtube" "YouTube" "streaming" "unlocked" "\$YT_LOC" "解锁 · \$YT_LOC"
else
  add_unlock "youtube" "YouTube" "streaming" "blocked" "" "屏蔽"
fi

# 10. Optional TCP 25 Mail Port Check
echo "📧 正在检测 TCP 25 邮局连通性..."
MAIL_ITEMS=""
check_smtp() {
  local provider="\$1" host="\$2"
  local open="false"
  if command -v timeout >/dev/null 2>&1; then
    if timeout 3 bash -c "exec 3<>/dev/tcp/\${host}/25" 2>/dev/null; then
      open="true"
    fi
  fi
  local item="{\"provider\":\"\${provider}\",\"host\":\"\${host}\",\"port25Open\":\${open},\"banner\":null,\"latencyMs\":null}"
  if [ -n "\$MAIL_ITEMS" ]; then MAIL_ITEMS="\${MAIL_ITEMS},\${item}"; else MAIL_ITEMS="\${item}"; fi
  printf "   [%-11s] 25端口: %s\\n" "\$provider" "\$( [ "\$open" = "true" ] && echo "开放" || echo "屏蔽" )"
}

check_smtp "Gmail" "gmail-smtp-in.l.google.com"
check_smtp "Outlook" "outlook-com.olc.protection.outlook.com"
check_smtp "Yahoo" "mta5.am0.yahoodns.net"
check_smtp "QQ Mail" "mx3.qq.com"
check_smtp "163 Mail" "163mx01.mxmail.netease.com"

PAYLOAD="{\"ip\":\"\$(json_escape "\$IP_ADDR")\",\"label\":\"\$(json_escape "\$LABEL")\",\"agentVersion\":\"1.0.0\",\"unlocks\":[\${UNLOCK_ITEMS}],\"mail\":[\${MAIL_ITEMS}]}"

echo "🚀 正在上报生成在线 IP 质量报告..."
RESP="\$(curl -sS -X POST "\${SERVER_URL}/api/reports" -H "Content-Type: application/json" -d "\$PAYLOAD")"
REPORT_URL="\$(printf '%s' "\$RESP" | sed -n 's/.*"url":"\\([^"]*\\)".*/\\1/p')"

echo ""
if [ -n "\$REPORT_URL" ]; then
  echo "✅ 报告已生成！浏览器打开查看完整卡片："
  echo "   \${REPORT_URL}"
else
  echo "⚠️ 上报响应: \$RESP"
fi
echo ""
`;
}
