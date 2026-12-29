(() => {
  const token = document.querySelector('meta[name="lindrop-token"]')?.content || "";
  if (location.search.includes("token=")) {
    try { history.replaceState(null, "", "/"); } catch {}
  }
  const $ = (id) => document.getElementById(id);

  let snap = null;
  let selectedPeer = null;
  let pendingFiles = [];
  let confirmMode = "notify";
  let formDirty = false;
  let savedFormSig = "";
  let savingCfg = false;
  let sending = false;
  let userStopped = false;
  let toastTimer = null;
  let lastPeersSig = "";
  let lastTrustSig = "";
  let lastHistorySig = "";

  async function api(path, method = "GET", body = null) {
    const opts = { method, headers: { "X-LinDrop-Token": token } };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try { const j = await res.json(); if (j?.error) msg = j.error; } catch {}
      throw new Error(msg);
    }
    return res.json();
  }

  function showToast(text, ok = true) {
    const el = $("toast");
    el.textContent = text;
    el.className = `toast ${ok ? "ok" : "err"}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 4000);
  }

  function fmtSize(n) {
    let v = Math.max(0, Number(n) || 0);
    for (const u of ["B", "KB", "MB", "GB"]) {
      if (v < 1024 || u === "GB") return u === "B" ? `${Math.round(v)} B` : `${v.toFixed(1)} ${u}`;
      v /= 1024;
    }
    return `${n} B`;
  }

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  // Tab navigation
  document.querySelectorAll(".nav-item[data-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-item[data-tab]").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".page").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`page-${btn.dataset.tab}`).classList.add("active");
    });
  });

  function renderSidebar() {
    const online = snap?.daemon_online;
    $("daemon-dot").className = `dot ${online ? "online" : "offline"}`;
    $("daemon-text").textContent = online ? "后台服务运行中" : "后台服务未运行";
    $("btn-start-daemon").classList.toggle("hidden", !!online);
    $("btn-stop-daemon").classList.toggle("hidden", !online);
    const st = snap?.status;
    $("net-meta").textContent = online && st
      ? `${st.name} · ${st.interface || "-"} (${st.address || "-"})`
      : "未检测到运行中的守护进程";
    $("nav-peer-count").textContent = String(snap?.peers?.length || 0);
    $("nav-trust-count").textContent = String(Object.keys(snap?.trusted || {}).length);
  }

  function renderPeers() {
    const box = $("peer-list");
    const peers = snap?.peers || [];
    const sig = JSON.stringify([peers, selectedPeer]);
    if (sig === lastPeersSig) return;
    lastPeersSig = sig;
    if (!peers.length) {
      box.innerHTML = `<div class="empty-hint">暂未发现附近设备。请确保手机与电脑在同一局域网，手机亮屏并开启「华为分享」或「小米互传」。</div>`;
      selectedPeer = null;
      renderFiles();
      return;
    }
    if (!selectedPeer || !peers.some((p) => p.id === selectedPeer)) {
      selectedPeer = peers[0].id;
    }
    box.innerHTML = peers.map((p) => {
      const sel = p.id === selectedPeer ? "selected" : "";
      const isMi = p.protocol === "lyra" || (p.brand || "").toLowerCase() === "xiaomi";
      const initials = isMi ? "MI" : (p.brand || "H").slice(0, 1).toUpperCase();
      const avClass = isMi ? "peer-avatar peer-avatar-xiaomi" : "peer-avatar";
      const protoLabel = isMi ? "小米互传" : "华为分享";
      return `<div class="peer-card ${sel}" data-id="${esc(p.id)}">
        <div class="${avClass}">${esc(initials)}</div>
        <div style="min-width:0;flex:1">
          <div class="peer-name">${esc(p.name)}</div>
          <div class="peer-sub">${protoLabel} · ${esc(p.kind)} · ${esc(p.host)}</div>
        </div>
        <button class="peer-block-btn" title="加入黑名单，不再显示此设备" data-block-id="${esc(p.id)}" data-block-name="${esc(p.name)}" data-block-brand="${esc(p.brand)}">拉黑</button>
      </div>`;
    }).join("");
    box.querySelectorAll(".peer-card").forEach((card) => {
      card.addEventListener("click", () => {
        selectedPeer = card.dataset.id;
        renderPeers();
      });
    });
    box.querySelectorAll("[data-block-id]").forEach((btn) => {
      btn.addEventListener("click", async (e) => {
        e.stopPropagation();
        const r = await api("/api/block/add", "POST", {
          id: btn.dataset.blockId,
          name: btn.dataset.blockName || "",
          brand: btn.dataset.blockBrand || "Huawei",
        });
        showToast(r.message || r.error || "已加入黑名单", !!r.ok);
        lastPeersSig = ""; lastTrustSig = "";
        await refresh();
      });
    });
    renderFiles();
  }

  function renderFiles() {
    const empty = $("drop-empty");
    const list = $("file-list");
    const bar = $("send-bar");
    const clearBtn = $("btn-clear-files");
    const has = pendingFiles.length > 0;
    empty.classList.toggle("hidden", has);
    list.classList.toggle("hidden", !has);
    bar.classList.toggle("hidden", !has);
    clearBtn.classList.toggle("hidden", !has);
    if (!has) return;

    list.innerHTML = pendingFiles.map((p, i) => {
      const name = p.split("/").pop() || p;
      return `<div class="file-row"><span>${esc(name)}</span><button class="btn btn-ghost btn-sm" data-rm="${i}">移除</button></div>`;
    }).join("");
    list.querySelectorAll("[data-rm]").forEach((b) => {
      b.addEventListener("click", () => {
        pendingFiles.splice(Number(b.dataset.rm), 1);
        renderFiles();
      });
    });

    const target = (snap?.peers || []).find((p) => p.id === selectedPeer);
    $("send-target-label").textContent = target ? `将发送 ${pendingFiles.length} 个文件至 ${target.name}` : "请先在上方选择目标设备";
    const sendBtn = $("btn-send-now");
    sendBtn.disabled = sending || !target;
    sendBtn.textContent = sending ? "正在发送..." : "立即发送";
  }

  function renderTrust() {
    const trusted = snap?.trusted || {};
    const blocked = snap?.blocked || {};
    const ls = snap?.last_sender;
    const sig = JSON.stringify([trusted, blocked, ls]);
    if (sig === lastTrustSig) return;
    lastTrustSig = sig;
    const lastBox = $("last-sender-box");
    if (!ls) {
      lastBox.innerHTML = `<div class="empty-hint">暂无最近接收记录。先用你的华为手机给本机发一次文件，即可在此一键设为信任手机。</div>`;
    } else {
      const exists = !!trusted[ls.device_identifier];
      lastBox.innerHTML = `<div class="list-row">
        <div>
          <div class="list-title">${esc(ls.name)} [${esc(ls.brand || "Huawei")}]</div>
          <div class="list-sub">最近接收于 ${esc(ls.seen_at)}</div>
        </div>
        ${exists
          ? `<span style="color:var(--green);font-weight:600;font-size:13px">已在白名单中</span>`
          : `<button class="btn btn-primary btn-sm" id="btn-trust-last">设为信任手机（自动秒收）</button>`}
      </div>`;
      $("btn-trust-last")?.addEventListener("click", async () => {
        const r = await api("/api/trust/add-last", "POST");
        showToast(r.message || r.error || "操作完成", !!r.ok);
        await refresh();
      });
    }

    const listBox = $("trusted-list");
    const entries = Object.entries(trusted);
    if (!entries.length) {
      listBox.innerHTML = `<div class="empty-hint">当前没有已信任的手机。</div>`;
    } else {
      listBox.innerHTML = entries.map(([fp, d]) => `<div class="list-row">
        <div>
          <div class="list-title">${esc(d.name)} [${esc(d.brand || "Huawei")}]</div>
          <div class="list-sub">指纹：${esc(fp.slice(0, 30))}… · 添加于 ${esc(d.added_at)}</div>
        </div>
        <button class="btn btn-danger btn-sm" data-untrust="${esc(fp)}">移除信任</button>
      </div>`).join("");
      listBox.querySelectorAll("[data-untrust]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const r = await api("/api/trust/remove", "POST", { target: btn.dataset.untrust });
          showToast(r.message || r.error || "已移除", !!r.ok);
          await refresh();
        });
      });
    }

    const blockBox = $("blocked-list");
    const bEntries = Object.entries(blocked);
    if (!bEntries.length) {
      blockBox.innerHTML = `<div class="empty-hint">黑名单为空。可在「传输与发送」的附近设备卡片上点击「拉黑」屏蔽他人设备。</div>`;
      return;
    }
    blockBox.innerHTML = bEntries.map(([id, d]) => `<div class="list-row">
      <div>
        <div class="list-title">${esc(d.name)} [${esc(d.brand || "Huawei")}]</div>
        <div class="list-sub">拉黑于 ${esc(d.added_at)} · ID: ${esc(id.slice(0, 26))}…</div>
      </div>
      <button class="btn btn-secondary btn-sm" data-unblock="${esc(id)}">移出黑名单</button>
    </div>`).join("");
    blockBox.querySelectorAll("[data-unblock]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const r = await api("/api/block/remove", "POST", { target: btn.dataset.unblock });
        showToast(r.message || r.error || "已移出黑名单", !!r.ok);
        lastPeersSig = ""; lastTrustSig = "";
        await refresh();
      });
    });
  }

  function currentFormSnapshot() {
    return JSON.stringify({
      name: $("cfg-name").value,
      destination: $("cfg-dest").value,
      interface: $("cfg-iface").value,
      confirm_mode: confirmMode,
      trusted_only: $("cfg-trusted-only").checked,
      auto_accept_trusted: $("cfg-auto-trusted").checked,
      autostart: $("cfg-autostart").checked,
    });
  }

  function updateSaveButton() {
    formDirty = !!savedFormSig && currentFormSnapshot() !== savedFormSig;
    $("btn-save-cfg").disabled = savingCfg || !formDirty;
    $("btn-reset-cfg").disabled = savingCfg || !formDirty;
  }

  function syncSettingsForm(force = false) {
    if (formDirty && !force) return;
    const st = snap?.status;
    const cfg = snap?.config || {};
    $("cfg-name").value = st?.name ?? cfg.name ?? "";
    $("cfg-dest").value = st?.destination ?? cfg.destination ?? "";
    confirmMode = st?.confirm_mode ?? cfg.confirm_mode ?? "notify";
    $("cfg-auto-trusted").checked = st?.auto_accept_trusted ?? cfg.auto_accept_trusted ?? true;
    $("cfg-trusted-only").checked = st?.trusted_only ?? cfg.trusted_only ?? false;
    $("cfg-autostart").checked = !!snap?.autostart;

    const sel = $("cfg-iface");
    const curIface = cfg.interface || "";
    const ifaces = snap?.interfaces || [];
    let opts = `<option value="">自动选择物理网卡</option>` +
      ifaces.map((l) => `<option value="${esc(l.name)}">${esc(l.name)} (${esc(l.address)}/${l.prefix})</option>`).join("");
    if (curIface && !ifaces.some((l) => l.name === curIface)) {
      opts += `<option value="${esc(curIface)}">${esc(curIface)} (当前离线)</option>`;
    }
    sel.innerHTML = opts;
    sel.value = curIface;
    updateSegmented();
    savedFormSig = currentFormSnapshot();
    updateSaveButton();
  }

  function updateSegmented() {
    document.querySelectorAll("#cfg-confirm-group .seg-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.val === confirmMode);
    });
  }

  function renderHistory() {
    const items = (snap?.history || []).slice().reverse();
    $("btn-clear-history").classList.toggle("hidden", items.length === 0);
    const sig = JSON.stringify(items);
    if (sig === lastHistorySig) return;
    lastHistorySig = sig;
    const box = $("history-list");
    if (!items.length) {
      box.innerHTML = `<div class="empty-hint">暂无传输记录。</div>`;
      return;
    }
    const fallback = snap?.status?.destination || snap?.config?.destination || "";
    box.innerHTML = items.map((it, idx) => `<div class="list-row">
      <div>
        <div class="list-title">${it.direction === "receive" ? "接收自" : "发送至"} ${esc(it.peer)} [${esc(it.brand || "Huawei")}] · ${it.count} 个文件 (${fmtSize(it.total)})</div>
        <div class="list-sub">${esc(it.time)}</div>
      </div>
      ${(it.files && it.files.length) ? `<button class="btn btn-secondary btn-sm" data-reveal="${idx}">打开文件夹</button>` : ""}
    </div>`).join("");
    box.querySelectorAll("[data-reveal]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const it = items[Number(btn.dataset.reveal)];
        api("/api/reveal", "POST", { paths: it.files || [], fallback_dir: fallback });
      });
    });
  }

  function renderFirewall() {
    const fw = snap?.firewall || snap?.status?.firewall;
    const card = $("fw-alert");
    if (!fw || !fw.needs_attention) {
      card.classList.add("hidden");
      return;
    }
    card.classList.remove("hidden");
    $("fw-summary").textContent = fw.summary || "系统防火墙可能拦截华为分享入站连接";
    $("btn-fw-fix").classList.toggle("hidden", !fw.can_auto_fix);
    const cmds = fw.commands || [];
    const pre = $("fw-cmds");
    pre.classList.toggle("hidden", !cmds.length);
    pre.textContent = cmds.join("\n");
  }

  function renderErrorReport() {
    const rep = snap?.last_error_report || snap?.status?.last_error_report;
    const card = $("err-report-alert");
    if (!rep) {
      card.classList.add("hidden");
      return;
    }
    card.classList.remove("hidden");
    $("err-report-title").textContent = `${rep.category || "传输异常"}（${rep.time || ""}）— 已自动打包诊断日志，是否反馈？`;
    $("err-report-summary").textContent = rep.summary || "";
    $("err-report-path").textContent = rep.bundle_path ? `日志包：${rep.bundle_path}` : "";
  }

  async function refresh() {
    if (userStopped) return;
    try {
      snap = await api("/api/snapshot");
      renderSidebar();
      if (snap?.app_version) {
        $("about-version-line").textContent = `当前版本：v${snap.app_version} · 点击右上角检查 GitHub 最新版本`;
      }
      renderFirewall();
      renderErrorReport();
      renderPeers();
      renderTrust();
      syncSettingsForm(false);
      renderHistory();
    } catch (err) {
      if (!userStopped) {
        showToast("与后台服务连接断开，请重新打开 LinDrop", false);
      }
    }
  }

  // Bind UI actions
  $("btn-err-feedback").addEventListener("click", async () => {
    const r = await api("/api/error-report/feedback", "POST");
    showToast(r.message || r.error || "已打开反馈邮件", !!r.ok);
  });
  $("btn-err-reveal").addEventListener("click", async () => {
    const rep = snap?.last_error_report || snap?.status?.last_error_report;
    if (rep?.bundle_path) {
      const parent = rep.bundle_path.split("/").slice(0, -1).join("/") || "";
      await api("/api/reveal", "POST", { paths: [rep.bundle_path], fallback_dir: parent });
      showToast("已在文件管理器中定位诊断日志包", true);
    }
  });
  $("btn-err-dismiss").addEventListener("click", async () => {
    await api("/api/error-report/dismiss", "POST");
    await refresh();
  });
  $("btn-refresh").addEventListener("click", async () => {
    lastPeersSig = ""; lastTrustSig = ""; lastHistorySig = "";
    await refresh();
    showToast("已刷新状态与设备列表", true);
  });
  $("btn-start-daemon").addEventListener("click", async () => {
    userStopped = false;
    const r = await api("/api/daemon/start", "POST");
    showToast(r.message || r.error, !!r.ok);
    await refresh();
  });
  let stopArmed = false;
  let stopTimer = null;
  $("btn-stop-daemon").addEventListener("click", async () => {
    const lbl = $("btn-stop-label");
    if (!stopArmed) {
      stopArmed = true;
      lbl.textContent = "再次点击确认退出";
      clearTimeout(stopTimer);
      stopTimer = setTimeout(() => {
        stopArmed = false;
        lbl.textContent = "退出服务";
      }, 3500);
      return;
    }
    stopArmed = false;
    clearTimeout(stopTimer);
    lbl.textContent = "退出服务";
    userStopped = true;
    try {
      const r = await api("/api/daemon/stop", "POST");
      showToast(r.message || "后台服务已退出", !!r.ok);
    } catch {
      showToast("后台服务已退出", true);
    }
    snap = { ...(snap || {}), daemon_online: false, status: null, peers: [] };
    renderSidebar();
    renderPeers();
  });
  $("btn-fw-fix").addEventListener("click", async () => {
    const btn = $("btn-fw-fix");
    btn.disabled = true;
    btn.textContent = "等待授权...";
    try {
      const r = await api("/api/firewall/fix", "POST");
      showToast(r.message || r.error || "操作完成", !!r.ok);
    } catch (err) {
      showToast(`放行失败: ${err.message || err}`, false);
    } finally {
      btn.disabled = false;
      btn.textContent = "一键自动放行";
      await refresh();
    }
  });
  $("btn-fw-dismiss").addEventListener("click", async () => {
    const r = await api("/api/firewall/dismiss", "POST");
    showToast(r.message || r.error || "已忽略", !!r.ok);
    await refresh();
  });
  const triggerPickFiles = async () => {
    showToast("正在打开系统文件选择器...", true);
    const r = await api("/api/pick-files", "POST");
    for (const p of r.paths || []) if (!pendingFiles.includes(p)) pendingFiles.push(p);
    renderFiles();
  };
  $("btn-pick-files").addEventListener("click", triggerPickFiles);
  $("drop-empty").style.cursor = "pointer";
  $("drop-empty").addEventListener("click", triggerPickFiles);
  $("btn-clear-files").addEventListener("click", () => { pendingFiles = []; renderFiles(); });
  $("btn-send-now").addEventListener("click", async () => {
    if (!selectedPeer || !pendingFiles.length || sending) return;
    sending = true; renderFiles();
    showToast("正在发送，请在手机上确认接收...", true);
    try {
      const r = await api("/api/send", "POST", { peer: selectedPeer, paths: pendingFiles });
      if (r.ok) pendingFiles = [];
      showToast(r.message || r.error || "发送结束", !!r.ok);
    } catch (err) {
      showToast(`发送异常: ${err.message || err}`, false);
    } finally {
      sending = false;
      renderFiles();
      await refresh();
    }
  });
  ["cfg-name", "cfg-dest", "cfg-iface", "cfg-auto-trusted", "cfg-trusted-only", "cfg-autostart"].forEach((id) => {
    $(id).addEventListener("input", updateSaveButton);
    $(id).addEventListener("change", updateSaveButton);
  });
  document.querySelectorAll("#cfg-confirm-group .seg-btn").forEach((b) => {
    b.addEventListener("click", () => { confirmMode = b.dataset.val; updateSegmented(); updateSaveButton(); });
  });
  $("btn-pick-folder").addEventListener("click", async () => {
    showToast("正在打开系统目录选择器...", true);
    const r = await api("/api/pick-folder", "POST", { initial: $("cfg-dest").value });
    if (r.path) {
      $("cfg-dest").value = r.path;
      updateSaveButton();
      showToast(`已选择目录：${r.path}（记得点保存）`, true);
    }
  });
  const openDest = async () => {
    const dir = $("cfg-dest").value || snap?.status?.destination || "";
    await api("/api/reveal", "POST", { paths: [], fallback_dir: dir });
    showToast("已请求打开文件夹", true);
  };
  let clearConfirmTimer = null;
  let clearArmed = false;
  $("btn-clear-history").addEventListener("click", async () => {
    const btn = $("btn-clear-history");
    if (!clearArmed) {
      clearArmed = true;
      btn.textContent = "再次点击确认清空";
      clearTimeout(clearConfirmTimer);
      clearConfirmTimer = setTimeout(() => {
        clearArmed = false;
        btn.textContent = "清空历史";
      }, 3500);
      return;
    }
    clearArmed = false;
    clearTimeout(clearConfirmTimer);
    btn.textContent = "清空历史";
    const r = await api("/api/history/clear", "POST");
    showToast(r.message || r.error || "已清空", !!r.ok);
    lastHistorySig = "";
    await refresh();
  });
  $("btn-open-dest").addEventListener("click", openDest);
  $("btn-open-dl").addEventListener("click", openDest);
  $("btn-reset-cfg").addEventListener("click", () => { syncSettingsForm(true); showToast("已还原当前配置", true); });
  $("btn-save-cfg").addEventListener("click", async () => {
    if (savingCfg || !formDirty) return;
    savingCfg = true;
    updateSaveButton();
    try {
      const r = await api("/api/config", "POST", {
        name: $("cfg-name").value,
        destination: $("cfg-dest").value,
        interface: $("cfg-iface").value,
        confirm_mode: confirmMode,
        trusted_only: $("cfg-trusted-only").checked,
        auto_accept_trusted: $("cfg-auto-trusted").checked,
        autostart: $("cfg-autostart").checked,
      });
      if (r.ok) {
        savedFormSig = currentFormSnapshot();
        formDirty = false;
      }
      showToast(r.message || r.error, !!r.ok);
    } catch (err) {
      showToast(`保存失败: ${err.message || err}`, false);
    } finally {
      savingCfg = false;
      updateSaveButton();
      await refresh();
    }
  });

  $("btn-open-github").addEventListener("click", () => {
    api("/api/open-url", "POST", { url: "https://github.com/XuLuzhang/lindrop" });
  });
  $("btn-open-mirror").addEventListener("click", () => {
    api("/api/open-url", "POST", { url: "https://gitee.com/xu-luzhang/lindrop" });
  });
  $("btn-open-issues").addEventListener("click", () => {
    api("/api/open-url", "POST", { url: "https://github.com/XuLuzhang/lindrop/issues/new" });
  });
  async function copyText(txt) {
    try {
      await navigator.clipboard.writeText(txt);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = txt; document.body.appendChild(ta); ta.select();
      document.execCommand("copy"); document.body.removeChild(ta);
    }
  }

  $("btn-export-logs").addEventListener("click", async () => {
    const r = await api("/api/logs/export", "POST");
    const box = $("log-export-result");
    box.classList.remove("hidden");
    if (r.ok) {
      box.innerHTML = `已保存诊断日志并定位文件：<code>${esc(r.path)}</code>（可直接作为邮件附件发送）`;
      showToast("诊断日志已导出并定位", true);
    } else {
      box.innerHTML = `<span style="color:var(--red)">${esc(r.error || "导出失败")}</span>`;
      showToast(r.error || "导出失败", false);
    }
  });
  $("btn-copy-logs").addEventListener("click", async () => {
    const r = await api("/api/logs/summary");
    if (r.ok && r.report) {
      await copyText(r.report);
      showToast("已复制最近诊断日志到剪贴板", true);
    } else {
      showToast(r.error || "读取日志失败", false);
    }
  });
  $("btn-mail-feedback").addEventListener("click", async () => {
    const ver = snap?.app_version || "0.1.0";
    const exp = await api("/api/logs/export", "POST");
    const box = $("log-export-result");
    let logTail = "";
    if (exp.ok) {
      box.classList.remove("hidden");
      box.innerHTML = `完整日志已保存至 <code>${esc(exp.path)}</code>，请将其作为附件随邮件发给作者（正文已自动附带日志摘要）。`;
      const raw = String(exp.report || "");
      logTail = raw.length > 1400 ? raw.slice(-1400) : raw;
    }
    const subj = encodeURIComponent(`LinDrop v${ver} 问题反馈（附诊断日志）`);
    const body = encodeURIComponent(
      `版本：v${ver}\n问题描述：\n（请简单描述操作步骤与手机型号）\n\n完整日志文件：${exp.path || "见导出目录"}\n\n--- 最近诊断日志摘要 ---\n${logTail}\n`
    );
    api("/api/open-url", "POST", { url: `mailto:xhw1251@gmail.com?subject=${subj}&body=${body}` });
    showToast("已导出完整诊断日志并打开邮件客户端（xhw1251@gmail.com）", true);
  });
  $("btn-copy-email").addEventListener("click", async () => {
    await copyText("xhw1251@gmail.com");
    showToast("已复制反馈邮箱：xhw1251@gmail.com", true);
  });
  $("btn-check-update").addEventListener("click", async () => {
    const btn = $("btn-check-update");
    const box = $("update-result");
    btn.disabled = true; btn.textContent = "检查中...";
    try {
      const r = await api("/api/check-update");
      box.classList.remove("hidden");
      if (!r.ok) {
        box.innerHTML = `<span style="color:var(--red)">${esc(r.error || "检查更新失败")}</span>`;
      } else if (r.has_update) {
        box.innerHTML = `<div style="display:flex;align-items:center;justify-content:space-between;gap:10px">
          <span><b>发现新版本 ${esc(r.latest)}</b>（当前 ${esc(r.current)}）</span>
          <button class="btn btn-primary btn-sm" id="btn-dl-update">前往下载</button>
        </div>`;
        $("btn-dl-update")?.addEventListener("click", () => api("/api/open-url", "POST", { url: r.url }));
      } else {
        box.innerHTML = `<span style="color:var(--green);font-weight:600">当前已是最新版本（${esc(r.current)}）</span>`;
      }
    } catch (err) {
      box.classList.remove("hidden");
      box.innerHTML = `<span style="color:var(--red)">检查失败：${esc(err.message || err)}</span>`;
    } finally {
      btn.disabled = false; btn.textContent = "检查更新";
    }
  });

  async function pollLoop() {
    await refresh();
    setTimeout(pollLoop, 2500);
  }
  pollLoop();
})();
