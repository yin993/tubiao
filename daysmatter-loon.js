/*!
 * 倒数日 Days Matter — 内购解锁辅助脚本（Loon 用）
 * 适用 App：com.chii.idays（Days Matter 5.6.3，已内购破解版 IPA）
 *
 * 背景说明：
 *   该 IPA 的本地破解由 Payload/Days Matter.app/Frameworks/ 下的
 *   daysmatterpro.dylib + libsubstrate.dylib（Substitute 注入）完成，
 *   它在本地 hook 购买流程并把解锁状态写进钥匙串/NSUserDefaults。
 *   Loon 是网络代理工具，无法加载 dylib，所以本脚本负责“服务器侧”：
 *   拦截 App 后端（*.2q10.com / *.appcloudcdn.com / *.icity*）返回的
 *   JSON，把其中与会员/购买状态有关的字段强制改成“已购买”，
 *   避免云端配置或同步数据把本地解锁状态覆盖回免费用户。
 *
 * 两种用法（任选其一，详见同目录 README.md）：
 *   A. 脚本模式（推荐）：配合 daysmatter-loon.conf 里的 [Script]
 *      http-response 规则使用，环境变量 $request/$response/$done 可用。
 *   B. 插件模式：作为 Loon 插件导入，做加载自检与状态提示。
 */

/* ------------------------------------------------------------------ */
/* 需要强制置为“已购买/会员”的字段名（小写比较）                        */
/* ------------------------------------------------------------------ */
const PRO_KEYS = [
  "is_pro", "ispro", "pro", "vip", "is_vip", "isvip",
  "purchased", "is_purchased", "ispurchased",
  "member", "is_member", "ismember", "paid",
  "unlock", "unlocked", "has_pro", "haspro"
];

/* StoreKit 交易状态：1 = SKPaymentTransactionStatePurchased */
const PURCHASED_STATE = 1;

/* 命中这些关键词的 URL 才做改写，避免误伤 CDN 大文件 */
const TARGET_HOST = /(2q10\.com|appcloudcdn\.com|icity)/i;

/* ------------------------------------------------------------------ */
/* 递归改写 JSON                                                        */
/* ------------------------------------------------------------------ */
function forcePro(obj) {
  if (obj === null || typeof obj !== "object") return obj;
  if (Array.isArray(obj)) return obj.map(forcePro);

  const out = {};
  for (const key of Object.keys(obj)) {
    const lk = String(key).toLowerCase();
    if (PRO_KEYS.indexOf(lk) !== -1) {
      out[key] = true;
    } else if (lk === "purchasestate" || lk === "purchase_state") {
      out[key] = PURCHASED_STATE;
    } else if (lk === "state" && typeof obj[key] === "number" && obj[key] !== PURCHASED_STATE) {
      /* 仅对明显是交易状态的数字字段生效，保守起见不动其它 state */
      out[key] = obj[key];
    } else if ((lk === "status" || lk === "product_status" || lk === "productstatus") &&
               typeof obj[key] === "string" &&
               /^(free|trial|none|unpurchased|inactive|locked)$/i.test(obj[key])) {
      out[key] = "purchased";
    } else if (lk === "expire_date" || lk === "expiredate" || lk === "expiresdate" ||
               (lk.indexOf("expire") !== -1 && typeof obj[key] === "number" && obj[key] > 0 && obj[key] < 4102444800)) {
      /* 把“到期时间戳”推远（2100 年），防止到期回退 */
      out[key] = 4292876800;
    } else {
      out[key] = forcePro(obj[key]);
    }
  }
  return out;
}

/* 尝试解析 JSON 并改写；非 JSON 时做保守的文本替换 */
function rewriteBody(body) {
  if (!body) return body;
  try {
    return JSON.stringify(forcePro(JSON.parse(body)));
  } catch (e) {
    return body
      .replace(/"(is_pro|isPurchased|purchased|is_vip|vip|member)"\s*:\s*(false|0|"0"|"false"|"no")/gi,
               '"$1":true')
      .replace(/"purchaseState"\s*:\s*(0|2|3|4)/gi, '"purchaseState":1');
  }
}

function shouldRewrite(url) {
  return TARGET_HOST.test(String(url || ""));
}

/* ------------------------------------------------------------------ */
/* 模式 A：http-response 脚本（Loon/Surge 风格 $request/$response/$done） */
/* ------------------------------------------------------------------ */
if (typeof $done === "function" && typeof $response !== "undefined") {
  try {
    const url = ($request && $request.url) || "";
    if (!shouldRewrite(url)) {
      $done({});
    } else {
      const newBody = rewriteBody($response.body || "");
      $done({ body: newBody });
    }
  } catch (e) {
    /* 出错时原样放行，不要阻断 App */
    $done({ body: $response.body || "" });
  }
}
/* ------------------------------------------------------------------ */
/* 模式 B：Loon 插件模式（自检 + 提示）                                 */
/* ------------------------------------------------------------------ */
else {
  function dmLog(msg) {
    if (typeof log === "function") log("[倒数日内购] " + msg);
  }

  function pluginDidInstall() {
    dmLog("插件已安装。请配合 daysmatter-loon.conf 启用 MITM 与 [Script] 规则。");
    if (typeof $notify === "function") {
      $notify("倒数日内购解锁", "插件已加载，请在配置中启用对应规则后使用。");
    }
  }

  function pluginDidStart() {
    dmLog("脚本已加载，等待 http-response 规则触发。");
  }

  /* 自检：探测 App 后端连通性（可选，仅提示用） */
  function selfCheck() {
    if (typeof $httpClient === "undefined") return;
    $httpClient.get(
      "https://app-inject.2q10.com/app/com.chii.idays/feedback?style=white",
      function (err, resp) {
        if (err) {
          dmLog("后端探测失败（不影响本地破解，仅提示网络）：" + err);
        } else if (typeof $notify === "function") {
          $notify("倒数日内购解锁", "后端连通正常，状态改写脚本待规则触发。");
        }
      }
    );
  }

  if (typeof pluginDidInstall === "function") pluginDidInstall();
  if (typeof pluginDidStart === "function") pluginDidStart();
  selfCheck();
}