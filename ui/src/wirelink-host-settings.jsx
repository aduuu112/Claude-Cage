import React, { useCallback, useEffect, useRef, useState } from "react";
import { ArrowLeftRight, Check, Copy, Laptop, LoaderCircle, LogOut, Plus, QrCode, RefreshCw, Server, Trash2, X } from "lucide-react";
import { api, writeClipboard } from "./api";
import { getClientContext } from "./client-context.mjs";
import { useSSHNavigation } from "./remote-hosts";
import { useTranslation } from "./interface-language.mjs";
import "./wirelink.css";

export function WireLinkClientSettings({ onConfirm, onOpenTransfer }) {
  const tr = useTranslation();
  const nav = useSSHNavigation();
  const ctx = getClientContext();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const disconnectHost = async () => {
    const ok = await onConfirm?.({
      title: tr("断开当前主机连接？"),
      body: tr("断开后将返回连接主机界面，你可以重新配对其他主机、切换为 SSH 或切回本机主机。"),
      confirm: tr("断开连接"),
    });
    if (ok === false) return;
    setBusy(true);
    setError("");
    try {
      if (nav?.disconnect) {
        await nav.disconnect();
      } else {
        const next = await api("/client/disconnect", { connection_id: ctx.connection_id || "" });
        sessionStorage.setItem("cage-wirelink-manual-disconnect", "1");
        sessionStorage.setItem(
          "cage-disconnected-generation",
          next?.connection_id || "disconnected",
        );
        location.reload();
      }
    } catch (e) {
      setError(e.message || tr("断开连接失败"));
    } finally {
      setBusy(false);
    }
  };

  const switchToHostRole = async () => {
    const ok = await onConfirm?.({
      title: tr("退出副机模式，切换为本机主机？"),
      body: tr("切换后将断开当前主机连接，并切回本机作为独立主机环境。"),
      confirm: tr("切换为主机"),
    });
    if (ok === false) return;
    setBusy(true);
    setError("");
    try {
      await api("/client/role", { role: "host" });
      sessionStorage.removeItem("cage-disconnected-generation");
      sessionStorage.removeItem("cage-wirelink-manual-disconnect");
      location.reload();
    } catch (e) {
      setError(e.message || tr("切换角色失败"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="wl-section" aria-label={tr("多机协同")}>
      <div className="section-title">
        <h3>{tr("多机协同")}</h3>
        <p>
          {tr("当前以副机模式连接到主机 {0}，项目文件保留在本机硬盘，由主机统一提供隔离环境与代理。", ctx.name || tr("远程主机"))}
        </p>
      </div>

      <div className="settings-card">
        <div className="settings-row">
          <div className="wl-peer-lead">
            <span className="wl-peer-icon">
              <Server size={16} strokeWidth={1.75} />
            </span>
            <span className="settings-row-copy">
              <strong>{ctx.name || tr("已连接主机")}</strong>
              <small className="wl-peer-meta">
                <span className="wl-dot is-ok" />
                {ctx.wirelink_direct ? tr("加密内网直连（WireLink）") : tr("SSH 远程连接")}
                {ctx.server_platform ? ` · ${ctx.server_platform}` : ""}
              </small>
            </span>
          </div>
          <div className="wl-row-actions">
            {onOpenTransfer && (
              <button type="button" className="primary" onClick={onOpenTransfer}>
                <ArrowLeftRight size={14} />
                {tr("跨机文件传输")}
              </button>
            )}
            <button type="button" disabled={busy} onClick={disconnectHost}>
              <LogOut size={14} />
              {tr("断开连接")}
            </button>
          </div>
        </div>
      </div>

      {ctx.can_switch_to_host && !ctx.client_only && (
        <>
          <div className="wl-heading-row">
            <h4>{tr("本机角色")}</h4>
          </div>
          <div className="settings-card">
            <div className="settings-row">
              <span className="settings-row-copy">
                <strong>{tr("当前角色：副机")}</strong>
                <small>{tr("如需在这台电脑独立运行 Cage 主环境与代理，可随时切换为主机模式。")}</small>
              </span>
              <button type="button" disabled={busy} onClick={switchToHostRole}>
                {tr("切换为本机主机")}
              </button>
            </div>
          </div>
        </>
      )}

      {error && (
        <p className="error-message" role="alert">
          {error}
        </p>
      )}
    </section>
  );
}

export function WireLinkHostSettings({ status, onConfirm, onOpenTransfer, onEnabledChange }) {
  const tr = useTranslation();
  const [host, setHost] = useState(null);
  const [roleInfo, setRoleInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState("");
  const onEnabledChangeRef = useRef(onEnabledChange);
  onEnabledChangeRef.current = onEnabledChange;

  const load = useCallback(async () => {
    try {
      const [hostData, roleData] = await Promise.all([
        api("/wirelink/host"),
        api("/client/role").catch(() => null),
      ]);
      setHost(hostData);
      onEnabledChangeRef.current?.(Boolean(hostData?.enabled));
      if (roleData) setRoleInfo(roleData);
      setError("");
    } catch (e) {
      setError(e.message || tr("无法读取多机协同状态"));
    } finally {
      setLoading(false);
    }
  }, [tr]);

  useEffect(() => {
    void load();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void load();
    }, 5000);
    return () => clearInterval(timer);
  }, [load]);

  const toggleEnabled = async (next) => {
    setBusy(true);
    setError("");
    try {
      const data = await api("/wirelink/host/enable", { enabled: next });
      setHost(data);
      onEnabledChangeRef.current?.(Boolean(data?.enabled));
    } catch (e) {
      setError(e.message || tr("切换多机协同开关失败"));
    } finally {
      setBusy(false);
    }
  };

  const startPairing = async () => {
    setBusy(true);
    setError("");
    try {
      const pairing = await api("/wirelink/host/pair", {});
      setHost((prev) => (prev ? { ...prev, active_pairing: pairing } : prev));
    } catch (e) {
      setError(e.message || tr("生成配对码失败"));
    } finally {
      setBusy(false);
    }
  };

  const cancelPairing = async () => {
    setBusy(true);
    setError("");
    try {
      await api("/wirelink/host/pair", undefined, "DELETE");
      setHost((prev) => (prev ? { ...prev, active_pairing: null } : prev));
    } catch (e) {
      setError(e.message || tr("取消配对失败"));
    } finally {
      setBusy(false);
    }
  };

  const revokePeer = async (peer) => {
    const ok = await onConfirm?.({
      title: tr("撤销设备连接权限？"),
      body: tr("撤销后，{0} 将立即断开连接并卸载其共享的本地目录。", peer.name),
      confirm: tr("撤销权限"),
      danger: true,
    });
    if (ok === false) return;
    setBusy(true);
    setError("");
    try {
      await api(`/wirelink/host/peers/${encodeURIComponent(peer.id)}`, undefined, "DELETE");
      await load();
    } catch (e) {
      setError(e.message || tr("撤销设备失败"));
    } finally {
      setBusy(false);
    }
  };

  const switchToClientRole = async () => {
    const ok = await onConfirm?.({
      title: tr("切换为副机模式？"),
      body: tr("切换后将进入连接主机界面，用于连入另一台主机。本机已有数据与配置会保留，随时可切回主机模式。"),
      confirm: tr("切换为副机"),
    });
    if (ok === false) return;
    setBusy(true);
    setError("");
    try {
      if (host?.enabled) {
        await api("/wirelink/host/enable", { enabled: false }).catch(() => {});
      }
      await api("/client/role", { role: "client" });
      sessionStorage.removeItem("cage-disconnected-generation");
      sessionStorage.removeItem("cage-wirelink-manual-disconnect");
      location.reload();
    } catch (e) {
      setError(e.message || tr("切换角色失败"));
    } finally {
      setBusy(false);
    }
  };

  const copyCode = async (code) => {
    try {
      await writeClipboard(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      try {
        await navigator.clipboard.writeText(code);
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
      } catch {
        setError(tr("复制失败，请手动选中配对码复制"));
      }
    }
  };

  const proxyOK = Boolean(status?.network_open && !status?.network_paused);
  const envOK = Boolean(status?.ready);
  const listenOK = Boolean(host?.running);
  const pairing = host?.active_pairing;
  const peers = host?.peers || [];

  return (
    <section className="wl-section" aria-label={tr("多机协同")}>
      <div className="section-title">
        <h3>{tr("多机协同")}</h3>
        <p>
          {tr("让其他副机通过加密内网共享本机唯一环境，无需重复安装虚拟机，也不占用额外硬盘空间。")}
        </p>
      </div>

      {loading ? (
        <div className="settings-card">
          <div className="settings-row">
            <LoaderCircle className="spin" size={16} />
            <span>{tr("正在读取多机协同状态…")}</span>
          </div>
        </div>
      ) : (
        <>
          <div className="settings-card">
            <label className="settings-switch-row">
              <span className="settings-row-copy">
                <strong>{tr("允许其他副机连入本机主机")}</strong>
                <small>{tr("仅接受已配对设备的加密内网直连，不修改系统路由，不影响本机住宅代理出站。")}</small>
              </span>
              <input
                type="checkbox"
                role="switch"
                checked={Boolean(host?.enabled)}
                disabled={busy}
                onChange={(e) => toggleEnabled(e.target.checked)}
              />
            </label>

            <div className="wl-status-strip" role="status">
              <span className="wl-status-item">
                <span className={`wl-dot ${proxyOK ? "is-ok" : "is-warn"}`} />
                {proxyOK ? tr("代理出站正常") : tr("代理未就绪")}
              </span>
              <span className="wl-status-item">
                <span className={`wl-dot ${envOK ? "is-ok" : "is-warn"}`} />
                {envOK ? tr("主机环境已就绪") : tr("环境未启动")}
              </span>
              <span className="wl-status-item">
                <span className={`wl-dot ${listenOK ? "is-ok" : ""}`} />
                {listenOK ? tr("内网端口 {0} 已监听", host.listen_port) : tr("内网监听未开启")}
              </span>
            </div>
          </div>

          {host?.enabled && (
            <>
              {pairing && (
                <div className="settings-card">
                  <div className="wl-pair-panel">
                    <div className="wl-pair-panel-head">
                      <strong>{tr("一次性配对码（5 分钟内有效）")}</strong>
                      <button type="button" className="icon-button" aria-label={tr("关闭配对码")} onClick={cancelPairing}>
                        <X size={16} />
                      </button>
                    </div>
                    {pairing.qr_data_url && (
                      <img className="wl-pair-qr" src={pairing.qr_data_url} alt={tr("主机配对二维码")} />
                    )}
                    <div className="wl-pair-confirm">
                      <span>{tr("核对码")}</span>
                      <code>{pairing.confirm_code}</code>
                    </div>
                    <textarea
                      className="wl-pair-code-box"
                      readOnly
                      rows={3}
                      value={pairing.code}
                      onFocus={(e) => e.target.select()}
                    />
                    <div className="wl-row-actions">
                      <button type="button" className="primary" onClick={() => copyCode(pairing.code)}>
                        {copied ? <Check size={15} /> : <Copy size={15} />}
                        {copied ? tr("已复制配对码") : tr("复制配对码")}
                      </button>
                      <button type="button" disabled={busy} onClick={startPairing}>
                        <QrCode size={15} />
                        {tr("重新生成")}
                      </button>
                    </div>
                    <p className="field-help">
                      {tr("在副机上打开 Cage，粘贴此配对码即可自动完成加密绑定。")}
                    </p>
                  </div>
                </div>
              )}

              <div className="wl-heading-row">
                <h4>
                  {tr("已配对副机")}
                  <span className="remote-pair-count">{peers.length}/8</span>
                </h4>
              </div>

              <div className="settings-card">
                {peers.length === 0 ? (
                  <div className="wl-empty-row">
                    {tr("暂无已配对的副机。点击下方按钮生成配对码，即可把 Windows 或其他电脑作为副机接入本机主机。")}
                  </div>
                ) : (
                  peers.map((peer) => (
                    <div className="settings-row" key={peer.id}>
                      <div className="wl-peer-lead">
                        <span className="wl-peer-icon">
                          <Laptop size={16} strokeWidth={1.75} />
                        </span>
                        <span className="settings-row-copy">
                          <strong>{peer.name}</strong>
                          <small className="wl-peer-meta">
                            <span className={`wl-dot ${peer.online ? "is-ok" : ""}`} />
                            {peer.online ? tr("已连接") : tr("离线")} · {peer.os || "workstation"} · {peer.wg_ip}
                          </small>
                        </span>
                      </div>
                      <div className="wl-row-actions">
                        {onOpenTransfer && (
                          <button type="button" onClick={() => onOpenTransfer(peer.id)}>
                            <ArrowLeftRight size={14} />
                            {tr("跨机传输")}
                          </button>
                        )}
                        <button type="button" disabled={busy} onClick={() => revokePeer(peer)}>
                          <Trash2 size={14} />
                          {tr("撤销")}
                        </button>
                      </div>
                    </div>
                  ))
                )}

                <div className="wl-card-footer">
                  <div className="wl-row-actions">
                    <button type="button" className="primary" disabled={busy} onClick={startPairing}>
                      <Plus size={15} />
                      {pairing ? tr("刷新配对码") : tr("添加副机")}
                    </button>
                    <button type="button" disabled={busy} onClick={load}>
                      <RefreshCw size={14} />
                      {tr("刷新")}
                    </button>
                  </div>
                  <span className="field-help">{tr("所有流量均经用户态 WireGuard 与双向 TLS 1.3 加密")}</span>
                </div>
              </div>
            </>
          )}

          {roleInfo && !roleInfo.locked_client_only && (
            <>
              <div className="wl-heading-row">
                <h4>{tr("本机角色")}</h4>
              </div>
              <div className="settings-card">
                <div className="settings-row">
                  <span className="settings-row-copy">
                    <strong>{tr("当前角色：主机")}</strong>
                    <small>{tr("如果本机不再运行独立环境，可随时切换为副机模式以连接其他主机。")}</small>
                  </span>
                  <button type="button" disabled={busy} onClick={switchToClientRole}>
                    {tr("切换为副机")}
                  </button>
                </div>
              </div>
            </>
          )}

          {error && (
            <p className="error-message" role="alert">
              {error}
            </p>
          )}
        </>
      )}
    </section>
  );
}
