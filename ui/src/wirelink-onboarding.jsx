import React, { useCallback, useEffect, useRef, useState } from "react";
import { Check, Computer, LoaderCircle, RefreshCw, Server, ShieldCheck, Trash2, Wrench } from "lucide-react";
import { api } from "./api";
import { LanguageSettings } from "./language-settings";
import logo from "./logo.png";
import { useTranslation } from "./interface-language.mjs";
import "./wirelink.css";

export function WireLinkOnboarding({
  hosts = [],
  recentHostId = "",
  connection,
  refresh,
  onReloadHosts,
  autoConnect = true,
  canSwitchToHost = false,
  onPaired,
  onSwitchToHost,
  onShowAdvancedSSH,
}) {
  const tr = useTranslation();
  const wireLinkHosts = hosts.filter((h) => h.transport === "wirelink");
  const [selectedHostId, setSelectedHostId] = useState("");
  const primaryHost =
    wireLinkHosts.find((h) => h.id === selectedHostId) ||
    wireLinkHosts.find((h) => h.id === recentHostId) ||
    wireLinkHosts[wireLinkHosts.length - 1] ||
    null;

  const [discovered, setDiscovered] = useState([]);
  const [scanning, setScanning] = useState(false);
  const [pairCode, setPairCode] = useState("");
  const [endpointOverride, setEndpointOverride] = useState("");
  const [showAdvancedEndpoint, setShowAdvancedEndpoint] = useState(false);
  const [showRepair, setShowRepair] = useState(false);
  const [confirmingUnbind, setConfirmingUnbind] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const autoAttempted = useRef(false);
  const mountedRef = useRef(true);
  const scanningRef = useRef(false);
  const scannedForViewRef = useRef(false);
  const refreshRef = useRef(refresh);
  refreshRef.current = refresh;
  const inputRef = useRef(null);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const scan = useCallback(async () => {
    if (scanningRef.current) return;
    scanningRef.current = true;
    setScanning(true);
    try {
      const res = await api("/client/wirelink/discover");
      if (mountedRef.current) setDiscovered(res?.hosts || []);
    } catch {
      if (mountedRef.current) setDiscovered([]);
    } finally {
      scanningRef.current = false;
      if (mountedRef.current) setScanning(false);
    }
  }, []);

  const quickReconnect = useCallback(
    async (hostId) => {
      setSubmitting(true);
      setError("");
      sessionStorage.removeItem("cage-wirelink-manual-disconnect");
      try {
        await api("/client/wirelink/quick-reconnect", { host_id: hostId || "" });
        await refreshRef.current?.();
      } catch (e) {
        if (mountedRef.current) {
          setError(e.message || tr("无法自动连接到主机，请确认主机已开机且 Cage 正在运行"));
        }
      } finally {
        if (mountedRef.current) setSubmitting(false);
      }
    },
    [tr],
  );

  const primaryHostId = primaryHost?.id || "";
  const inPairingView = !primaryHostId || showRepair;

  useEffect(() => {
    if (primaryHostId && !showRepair && autoConnect && !autoAttempted.current && connection?.state !== "connecting") {
      autoAttempted.current = true;
      void quickReconnect(primaryHostId);
    }
  }, [primaryHostId, showRepair, autoConnect, connection?.state, quickReconnect]);

  useEffect(() => {
    if (!inPairingView) {
      scannedForViewRef.current = false;
      return;
    }
    if (!scannedForViewRef.current) {
      scannedForViewRef.current = true;
      void scan();
    }
  }, [inPairingView, scan]);

  const submitPair = async (event) => {
    event?.preventDefault();
    const cleaned = pairCode.trim();
    if (!cleaned || submitting) return;
    setSubmitting(true);
    setError("");
    sessionStorage.removeItem("cage-wirelink-manual-disconnect");
    try {
      const res = await api("/client/wirelink/pair", {
        pair_code: cleaned,
        endpoint_override: endpointOverride.trim(),
      });
      if (res?.host?.id) {
        setSelectedHostId(res.host.id);
        onPaired?.(res.host);
      }
      setPairCode("");
      setShowRepair(false);
      await refresh?.();
    } catch (e) {
      setError(e.message || tr("配对失败，请确认配对码未过期且两台电脑网络互通"));
    } finally {
      setSubmitting(false);
    }
  };

  const unbindHost = async (target) => {
    if (!target || submitting) return;
    setSubmitting(true);
    setError("");
    try {
      await api(`/client/hosts/${encodeURIComponent(target.id)}`, undefined, "DELETE");
      setConfirmingUnbind(false);
      setSelectedHostId("");
      if (onReloadHosts) {
        await onReloadHosts();
      } else {
        await refresh?.();
      }
    } catch (e) {
      setError(e.message || tr("解除绑定失败"));
    } finally {
      setSubmitting(false);
    }
  };

  const switchToHost = async () => {
    setSubmitting(true);
    setError("");
    sessionStorage.removeItem("cage-wirelink-manual-disconnect");
    try {
      await api("/client/role", { role: "host" });
      await onSwitchToHost?.();
    } catch (e) {
      setError(e.message || tr("切换为本机主机失败"));
    } finally {
      setSubmitting(false);
    }
  };

  const connecting = submitting || connection?.state === "connecting";
  const phaseLabel =
    connection?.phase === "wirelink_discover"
      ? tr("正在寻找主机…")
      : connection?.phase === "wirelink_tunnel"
        ? tr("正在建立加密隧道…")
        : connection?.phase === "server_handshake"
          ? tr("正在验证主机身份…")
          : tr("正在连接主机…");

  // State B: Paired -> zero-click auto-reconnect view in native .environment-picker layout.
  if (primaryHost && !showRepair) {
    return (
      <main className="environment-picker">
        <div className="environment-picker-header">
          <div className="startup-language-slot">
            <LanguageSettings compact />
          </div>
        </div>
        <div className="wl-picker-body">
          <img className="environment-logo" src={logo} alt="" />
          <h1>{tr("连接主机")}</h1>
          <p>{tr("已绑定主机 {0}，不占本机虚拟机资源。", primaryHost.name)}</p>

          <div className="wl-onboard-card">
            <div className="wl-onboard-body">
              {connecting ? (
                <div className="wl-status-item">
                  <LoaderCircle className="spin" size={16} />
                  <span>{phaseLabel}</span>
                </div>
              ) : (
                <>
                  {wireLinkHosts.length > 1 && (
                    <select
                      aria-label={tr("选择已配对主机")}
                      value={primaryHost.id}
                      onChange={(e) => {
                        setSelectedHostId(e.target.value);
                        setError("");
                      }}
                    >
                      {wireLinkHosts.map((h) => (
                        <option key={h.id} value={h.id}>
                          {h.name}
                        </option>
                      ))}
                    </select>
                  )}
                  <p>
                    {connection?.message ||
                      error ||
                      (!autoConnect
                        ? tr("已断开当前主机连接。你可以重试连接、重新配对其他主机或切换模式。")
                        : tr("尚未连上主机，请确认主机已开机未休眠且 Cage 正在运行。"))}
                  </p>
                  <div className="environment-actions">
                    <button type="button" className="primary" onClick={() => quickReconnect(primaryHost.id)}>
                      <RefreshCw size={14} />
                      {tr("重试连接")}
                    </button>
                    <button type="button" onClick={() => { setConfirmingUnbind(false); setShowRepair(true); }}>
                      {tr("重新配对主机")}
                    </button>
                    {confirmingUnbind ? (
                      <>
                        <button type="button" className="danger-button" disabled={submitting} onClick={() => unbindHost(primaryHost)}>
                          <Trash2 size={14} />
                          {tr("确认解绑？")}
                        </button>
                        <button type="button" className="quiet-button" disabled={submitting} onClick={() => setConfirmingUnbind(false)}>
                          {tr("取消")}
                        </button>
                      </>
                    ) : (
                      <button type="button" className="quiet-button" onClick={() => setConfirmingUnbind(true)}>
                        <Trash2 size={14} />
                        {tr("解除绑定")}
                      </button>
                    )}
                  </div>
                </>
              )}
            </div>
          </div>

          <div className="wl-onboard-footer-actions">
            {canSwitchToHost && (
              <button type="button" className="quiet-button" disabled={connecting} onClick={switchToHost}>
                <Server size={14} />
                {tr("退出副机模式，改由本机作为主机")}
              </button>
            )}
            <button type="button" className="quiet-button" onClick={onShowAdvancedSSH}>
              <Wrench size={14} />
              {tr("高级：通过 SSH 连接服务器")}
            </button>
          </div>
        </div>
      </main>
    );
  }

  // State A: First-run guided pairing inside native .environment-picker layout.
  return (
    <main className="environment-picker">
      <div className="environment-picker-header">
        <div className="startup-language-slot">
          <LanguageSettings compact />
        </div>
      </div>
      <div className="wl-picker-body">
        <img className="environment-logo" src={logo} alt="" />
        <h1>{tr("连接到主机")}</h1>
        <p>{tr("只需配对一次，以后每次打开都会自动直连并共享本机项目文件夹。")}</p>

        {/* Step 1: Auto LAN discovery */}
        <section className="wl-onboard-card">
          <div className="wl-onboard-head">
            <strong>{tr("1. 局域网自动发现")}</strong>
            <button type="button" className="quiet-button" disabled={scanning} onClick={scan}>
              {scanning ? <LoaderCircle className="spin" size={14} /> : <RefreshCw size={14} />}
              {scanning ? tr("扫描中…") : tr("重新扫描")}
            </button>
          </div>
          {discovered.length > 0 ? (
            <div>
              {discovered.map((item) => {
                const isPicked = endpointOverride === item.endpoint;
                return (
                  <div className={`wl-onboard-row ${isPicked ? "is-selected" : ""}`} key={`${item.instance_prefix}-${item.ip}`}>
                    <div className="wl-peer-lead">
                      <span className="wl-peer-icon">
                        <Computer size={16} strokeWidth={1.75} />
                      </span>
                      <span className="settings-row-copy">
                        <strong>{item.name}</strong>
                        <small className="wl-peer-meta">
                          <span className={`wl-dot ${item.pairing_open ? "is-ok" : ""}`} />
                          {item.ip} · {item.pairing_open ? tr("配对窗口已开启") : tr("请在主机生成配对码")}
                        </small>
                      </span>
                    </div>
                    <button
                      type="button"
                      className={isPicked ? "primary" : undefined}
                      onClick={() => {
                        setEndpointOverride(item.endpoint);
                        inputRef.current?.focus();
                      }}
                    >
                      {isPicked && <Check size={14} />}
                      {isPicked ? tr("已选择") : tr("选择")}
                    </button>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="wl-onboard-body">
              <p>
                {scanning
                  ? tr("正在搜索同一网络下已开启「多机协同」的主机…")
                  : tr("未自动发现主机。若处于跨网段或已有内网，直接粘贴下方配对码即可连接。")}
              </p>
            </div>
          )}
        </section>

        {/* Step 2: Paste pairing code */}
        <form className="wl-onboard-card" onSubmit={submitPair}>
          <div className="wl-onboard-head">
            <strong>{tr("2. 粘贴一次性配对码")}</strong>
          </div>
          <div className="wl-onboard-body">
            <textarea
              ref={inputRef}
              className="wl-pair-code-box"
              rows={3}
              value={pairCode}
              disabled={connecting}
              placeholder={tr("粘贴主机生成的 CAGE-HOST-... 配对码")}
              onChange={(e) => {
                setPairCode(e.target.value);
                setError("");
              }}
            />

            {showAdvancedEndpoint && (
              <input
                value={endpointOverride}
                disabled={connecting}
                placeholder={tr("可选：主机内网地址（如 192.168.1.25:51829）")}
                onChange={(e) => setEndpointOverride(e.target.value)}
              />
            )}

            <div className="environment-actions">
              <button type="submit" className="primary" disabled={connecting || !pairCode.trim()}>
                {connecting ? <LoaderCircle className="spin" size={14} /> : <ShieldCheck size={14} />}
                {connecting ? phaseLabel : tr("配对并连接")}
              </button>
              <button type="button" className="quiet-button" onClick={() => setShowAdvancedEndpoint((v) => !v)}>
                {showAdvancedEndpoint ? tr("收起地址") : tr("手动指定内网地址")}
              </button>
              {primaryHost && (
                <button type="button" className="quiet-button" onClick={() => setShowRepair(false)}>
                  {tr("返回已绑定主机")}
                </button>
              )}
            </div>

            {(error || (connection?.state === "failed" && connection?.message)) && (
              <p className="error-message" role="alert">
                {error || connection?.message}
              </p>
            )}
          </div>
        </form>

        <div className="wl-onboard-links">
          <details>
            <summary>{tr("如何获取配对码？")}</summary>
            <ol>
              <li>{tr("在主机电脑打开 Cage，确认代理与环境已就绪；")}</li>
              <li>{tr("进入「设置 → 多机协同」，开启「允许其他副机连入本机主机」；")}</li>
              <li>{tr("点击「添加副机」，复制 CAGE-HOST-... 配对码粘贴到上方即可。")}</li>
            </ol>
          </details>
        </div>

        <div className="wl-onboard-footer-actions">
          {canSwitchToHost && (
            <button type="button" className="quiet-button" disabled={connecting} onClick={switchToHost}>
              <Server size={14} />
              {tr("改由本机作为主机")}
            </button>
          )}
          <button type="button" className="quiet-button" onClick={onShowAdvancedSSH}>
            <Wrench size={14} />
            {tr("高级：通过 SSH 连接服务器")}
          </button>
        </div>
      </div>
    </main>
  );
}
