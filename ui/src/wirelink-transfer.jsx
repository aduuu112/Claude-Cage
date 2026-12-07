import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowLeft,
  ArrowLeftRight,
  ArrowRight,
  ChevronRight,
  File as FileIcon,
  Folder,
  FolderPlus,
  HardDrive,
  Laptop,
  LoaderCircle,
  RefreshCw,
  Server,
  Trash2,
  X,
} from "lucide-react";
import { api, native, nativeAvailable } from "./api";
import { getClientContext, isRemoteClient, runtimeURL } from "./client-context.mjs";
import { useTranslation } from "./interface-language.mjs";
import "./wirelink-transfer.css";

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let val = bytes;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

function osLabel(osName) {
  if (osName === "darwin") return "macOS";
  if (osName === "windows") return "Windows";
  if (osName === "linux") return "Linux";
  return osName || "";
}

function parentRelPath(relPath) {
  const parts = (relPath || "").split("/").filter(Boolean);
  parts.pop();
  return parts.join("/");
}

export function FileTransferPanel({ onConfirm, initialPeerId = "" }) {
  const tr = useTranslation();
  const remote = isRemoteClient();
  const ctx = getClientContext();
  const wireLinkCompanion = Boolean(remote && ctx.wirelink_direct);
  const isHostMode = !remote;
  const supported = isHostMode || wireLinkCompanion;
  const apiBase = isHostMode ? "/wirelink/transfer" : "/client/transfer";

  const [peers, setPeers] = useState([]);
  const [selectedPeerID, setSelectedPeerID] = useState(initialPeerId || "");
  const [localMeta, setLocalMeta] = useState({ os: "", host_name: "", roots: [] });
  const [remoteMeta, setRemoteMeta] = useState({ os: "", host_name: "", roots: [] });
  const [remoteOffline, setRemoteOffline] = useState(false);
  const [localRootID, setLocalRootID] = useState("");
  const [remoteRootID, setRemoteRootID] = useState("");
  const [localPath, setLocalPath] = useState("");
  const [remotePath, setRemotePath] = useState("");
  const [localListing, setLocalListing] = useState({ entries: [], free_bytes: 0, total_bytes: 0 });
  const [remoteListing, setRemoteListing] = useState({ entries: [], free_bytes: 0, total_bytes: 0 });

  // Direction: "local_to_remote" (Left=Local -> Right=Remote) or "remote_to_local" (swapped)
  const [direction, setDirection] = useState("local_to_remote");
  const [selectedPaths, setSelectedPaths] = useState([]);
  const [jobs, setJobs] = useState([]);
  const [dismissedJobID, setDismissedJobID] = useState("");
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [managingRoots, setManagingRoots] = useState(false);
  const mounted = useRef(true);

  useEffect(() => {
    if (initialPeerId) setSelectedPeerID(initialPeerId);
  }, [initialPeerId]);

  const activePeer = useMemo(() => {
    if (peers.length === 0) return null;
    return peers.find((p) => p.id === selectedPeerID) || peers.find((p) => p.online) || peers[0];
  }, [peers, selectedPeerID]);

  const effectivePeerID = isHostMode ? activePeer?.id || "" : "host";

  const loadLocalRoots = useCallback(async () => {
    if (!supported) return;
    const l = await api(`${apiBase}/local/roots`);
    if (!mounted.current) return;
    setLocalMeta(l);
    setLocalRootID((prev) => (l.roots?.some((r) => r.id === prev) ? prev : l.roots?.[0]?.id || ""));
  }, [apiBase, supported]);

  const loadRemoteRoots = useCallback(
    async (peerID) => {
      if (!supported) return;
      if (isHostMode && !peerID) {
        setRemoteMeta({ os: "", host_name: "", roots: [] });
        setRemoteRootID("");
        setRemoteListing({ entries: [], free_bytes: 0, total_bytes: 0 });
        setRemoteOffline(false);
        return;
      }
      try {
        const suffix = isHostMode ? `?peer=${encodeURIComponent(peerID)}` : "";
        const r = await api(`${apiBase}/remote/roots${suffix}`);
        if (!mounted.current) return;
        setRemoteMeta(r);
        setRemoteRootID((prev) => (r.roots?.some((x) => x.id === prev) ? prev : r.roots?.[0]?.id || ""));
        setRemoteOffline(false);
      } catch {
        if (!mounted.current) return;
        setRemoteMeta({ os: "", host_name: "", roots: [] });
        setRemoteRootID("");
        setRemoteListing({ entries: [], free_bytes: 0, total_bytes: 0 });
        setRemoteOffline(true);
      }
    },
    [apiBase, isHostMode, supported],
  );

  const loadAll = useCallback(async () => {
    if (!supported) {
      setLoading(false);
      return;
    }
    try {
      const [, peerRes] = await Promise.all([
        loadLocalRoots(),
        api(`${apiBase}/peers`).catch(() => ({ peers: [] })),
      ]);
      if (!mounted.current) return;
      const list = Array.isArray(peerRes?.peers) ? peerRes.peers : [];
      setPeers(list);
      let nextPeer = "";
      if (isHostMode) {
        const chosen =
          list.find((p) => p.id === selectedPeerID) ||
          list.find((p) => p.id === initialPeerId) ||
          list.find((p) => p.online) ||
          list[0];
        nextPeer = chosen?.id || "";
        if (nextPeer !== selectedPeerID) setSelectedPeerID(nextPeer);
      } else {
        nextPeer = "host";
      }
      await loadRemoteRoots(nextPeer);
      setError("");
    } catch (e) {
      if (mounted.current) setError(e.message || tr("无法加载传输目录"));
    } finally {
      if (mounted.current) setLoading(false);
    }
  }, [apiBase, initialPeerId, isHostMode, loadLocalRoots, loadRemoteRoots, selectedPeerID, supported, tr]);

  const loadLocalDir = useCallback(
    async (rootID, rel) => {
      if (!rootID) {
        setLocalListing({ entries: [], free_bytes: 0, total_bytes: 0 });
        return;
      }
      try {
        const q = new URLSearchParams({ root: rootID, path: rel || "" });
        const data = await api(`${apiBase}/local/list?${q.toString()}`);
        if (mounted.current) setLocalListing(data);
      } catch (e) {
        if (mounted.current) setError(e.message);
      }
    },
    [apiBase],
  );

  const loadRemoteDir = useCallback(
    async (peerID, rootID, rel) => {
      if (!rootID || (isHostMode && !peerID)) {
        setRemoteListing({ entries: [], free_bytes: 0, total_bytes: 0 });
        return;
      }
      try {
        const q = new URLSearchParams({ root: rootID, path: rel || "" });
        if (isHostMode && peerID) q.set("peer", peerID);
        const data = await api(`${apiBase}/remote/list?${q.toString()}`);
        if (mounted.current) {
          setRemoteListing(data);
          setRemoteOffline(false);
        }
      } catch {
        if (mounted.current) {
          setRemoteListing({ entries: [], free_bytes: 0, total_bytes: 0 });
          setRemoteOffline(true);
        }
      }
    },
    [apiBase, isHostMode],
  );

  useEffect(() => {
    mounted.current = true;
    void loadAll();
    return () => {
      mounted.current = false;
    };
  }, [loadAll]);

  useEffect(() => {
    void loadLocalDir(localRootID, localPath);
  }, [localRootID, localPath, loadLocalDir]);

  useEffect(() => {
    if (!remoteOffline && remoteRootID) {
      void loadRemoteDir(effectivePeerID, remoteRootID, remotePath);
    } else if (!remoteRootID) {
      setRemoteListing({ entries: [], free_bytes: 0, total_bytes: 0 });
    }
  }, [effectivePeerID, remoteRootID, remotePath, remoteOffline, loadRemoteDir]);

  const viewRef = useRef({ effectivePeerID, localRootID, localPath, remoteRootID, remotePath });
  viewRef.current = { effectivePeerID, localRootID, localPath, remoteRootID, remotePath };

  useEffect(() => {
    if (!supported) return;
    const es = new EventSource(runtimeURL(`${apiBase}/jobs/events`));
    es.addEventListener("snapshot", (ev) => {
      try {
        const data = JSON.parse(ev.data);
        if (mounted.current && Array.isArray(data.jobs)) setJobs(data.jobs);
      } catch {
        /* ignore */
      }
    });
    es.addEventListener("progress", (ev) => {
      try {
        const prog = JSON.parse(ev.data);
        if (!mounted.current) return;
        setJobs((prev) => {
          const idx = prev.findIndex((j) => j.job_id === prog.job_id);
          if (idx === -1) return [prog, ...prev].slice(0, 10);
          const next = [...prev];
          next[idx] = prog;
          return next;
        });
        if (prog.state === "running") {
          setDismissedJobID("");
        } else if (prog.state === "completed") {
          const cur = viewRef.current;
          void loadLocalDir(cur.localRootID, cur.localPath);
          void loadRemoteDir(cur.effectivePeerID, cur.remoteRootID, cur.remotePath);
          setNotice(tr("文件复制完成，已通过 SHA-256 完整性校验。"));
        }
      } catch {
        /* ignore */
      }
    });
    return () => es.close();
  }, [apiBase, supported, loadLocalDir, loadRemoteDir, tr]);

  const addLocalRoot = async () => {
    setBusy(true);
    setError("");
    try {
      let chosen = "";
      if (nativeAvailable()) {
        chosen = await native("chooseFolder");
      }
      if (!chosen) return;
      const added = await api(`${apiBase}/local/roots`, { path: chosen, writable: true });
      await loadLocalRoots();
      setLocalRootID(added.id);
      setLocalPath("");
      setNotice(tr("已授权目录：{0}", added.path));
    } catch (e) {
      setError(e.message || tr("添加授权目录失败"));
    } finally {
      setBusy(false);
    }
  };

  const removeLocalRoot = async (root) => {
    const ok = await onConfirm?.({
      title: tr("取消目录授权？"),
      body: tr("取消后，{0} 将不再对跨机文件传输可见。硬盘中的原文件不会被删除。", root.path),
      confirm: tr("取消授权"),
    });
    if (ok === false) return;
    setBusy(true);
    setError("");
    try {
      await api(`${apiBase}/local/roots/${encodeURIComponent(root.id)}`, undefined, "DELETE");
      await loadLocalRoots();
      setSelectedPaths([]);
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  };

  const handlePeerChange = async (nextPeerID) => {
    setSelectedPeerID(nextPeerID);
    setRemotePath("");
    setRemoteRootID("");
    setSelectedPaths([]);
    setNotice("");
    setError("");
    await loadRemoteRoots(nextPeerID);
  };

  const swapDirection = () => {
    setDirection((d) => (d === "local_to_remote" ? "remote_to_local" : "local_to_remote"));
    setSelectedPaths([]);
    setNotice("");
    setError("");
  };

  const toggleSelect = (relPath) => {
    setSelectedPaths((prev) =>
      prev.includes(relPath) ? prev.filter((p) => p !== relPath) : [...prev, relPath],
    );
  };

  const canTransfer = Boolean(
    localRootID && remoteRootID && !remoteOffline && (!isHostMode || Boolean(effectivePeerID)),
  );

  const startTransfer = async () => {
    if (selectedPaths.length === 0 || busy || !canTransfer) return;
    const isLocalSrc = direction === "local_to_remote";
    setBusy(true);
    setError("");
    setNotice("");
    setDismissedJobID("");
    try {
      await api(`${apiBase}/jobs`, {
        peer_id: isHostMode ? effectivePeerID : undefined,
        direction,
        mode: "copy",
        source_root: isLocalSrc ? localRootID : remoteRootID,
        source_paths: selectedPaths,
        dest_root: isLocalSrc ? remoteRootID : localRootID,
        dest_dir: isLocalSrc ? remotePath : localPath,
        conflict_policy: "rename",
      });
      setSelectedPaths([]);
    } catch (e) {
      setError(e.message || tr("启动传输任务失败"));
    } finally {
      setBusy(false);
    }
  };

  const cancelJob = async (jobID) => {
    try {
      await api(`${apiBase}/jobs/${encodeURIComponent(jobID)}/cancel`, {});
    } catch {
      /* ignore */
    }
  };

  const activeJob = useMemo(() => {
    const candidate = jobs.find((j) => j.state === "running") || jobs[0] || null;
    if (!candidate) return null;
    if (candidate.state !== "running" && candidate.job_id === dismissedJobID) return null;
    return candidate;
  }, [jobs, dismissedJobID]);

  if (!supported) {
    return (
      <section className="wl-section" aria-label={tr("跨机传输")}>
        <div className="section-title">
          <h3>{tr("跨机传输")}</h3>
          <p>{tr("请先通过多机协同（WireLink）连接主机后再使用跨机传输。")}</p>
        </div>
      </section>
    );
  }

  const localDisplayName = localMeta.host_name || osLabel(localMeta.os) || tr("本机");
  const remoteDisplayName =
    remoteMeta.host_name ||
    activePeer?.name ||
    osLabel(remoteMeta.os || activePeer?.os) ||
    (isHostMode ? tr("副机") : tr("主机"));
  const leftSide = direction === "local_to_remote" ? "local" : "remote";
  const rightSide = direction === "local_to_remote" ? "remote" : "local";
  const sourceLabel = leftSide === "local" ? localDisplayName : remoteDisplayName;
  const destLabel = rightSide === "local" ? localDisplayName : remoteDisplayName;
  const localRoots = localMeta.roots || [];

  const renderPane = (side) => {
    const isLocal = side === "local";
    const isSource = (direction === "local_to_remote" && isLocal) || (direction === "remote_to_local" && !isLocal);
    const meta = isLocal ? localMeta : remoteMeta;
    const roots = meta.roots || [];
    const rootID = isLocal ? localRootID : remoteRootID;
    const setRootID = isLocal ? setLocalRootID : setRemoteRootID;
    const relPath = isLocal ? localPath : remotePath;
    const setRelPath = isLocal ? setLocalPath : setRemotePath;
    const listing = isLocal ? localListing : remoteListing;
    const entries = listing.entries || [];
    const usedRatio =
      listing.total_bytes > 0 ? Math.min(100, Math.round(((listing.total_bytes - listing.free_bytes) / listing.total_bytes) * 100)) : 0;
    const lowSpace = listing.total_bytes > 0 && listing.free_bytes / listing.total_bytes < 0.15;
    const crumbs = relPath ? relPath.split("/").filter(Boolean) : [];
    const paneRole = isLocal ? tr("本机") : isHostMode ? tr("副机") : tr("主机");
    const paneName = isLocal ? localDisplayName : remoteDisplayName;
    const allSelected = isSource && entries.length > 0 && entries.every((e) => selectedPaths.includes(e.rel_path));

    const toggleSelectAll = () => {
      if (!isSource || entries.length === 0) return;
      if (allSelected) setSelectedPaths([]);
      else setSelectedPaths(entries.map((e) => e.rel_path));
    };

    const goUp = () => {
      if (!relPath) return;
      setRelPath(parentRelPath(relPath));
      if (isSource) setSelectedPaths([]);
    };

    const renderBody = () => {
      if (loading) {
        return (
          <div className="ft-pane-empty">
            <LoaderCircle className="spin" size={16} />
          </div>
        );
      }
      if (!isLocal && isHostMode && peers.length === 0) {
        return <div className="ft-pane-empty">{tr("尚未配对任何副机，请先在「多机协同」中添加副机。")}</div>;
      }
      if (!isLocal && remoteOffline) {
        return (
          <div className="ft-pane-empty ft-pane-empty-action">
            <p>{tr("对端设备当前离线，请确认对方已保持连接后刷新。")}</p>
            <button type="button" disabled={busy} onClick={() => void loadAll()}>
              <RefreshCw size={14} />
              {tr("刷新")}
            </button>
          </div>
        );
      }
      if (roots.length === 0) {
        if (isLocal) {
          return (
            <div className="ft-pane-empty ft-pane-empty-action">
              <p>{tr("尚未添加本机共享目录")}</p>
              {nativeAvailable() && (
                <button type="button" className="primary" disabled={busy} onClick={addLocalRoot}>
                  <FolderPlus size={14} />
                  {tr("添加本机共享目录…")}
                </button>
              )}
            </div>
          );
        }
        return (
          <div className="ft-pane-empty ft-pane-empty-action">
            <p>{tr("对方尚未添加共享目录，请在对方「跨机传输 → 管理共享区」中添加后刷新。")}</p>
            <button type="button" disabled={busy} onClick={() => void loadRemoteRoots(effectivePeerID)}>
              <RefreshCw size={14} />
              {tr("刷新")}
            </button>
          </div>
        );
      }
      if (entries.length === 0) {
        return <div className="ft-pane-empty">{tr("当前文件夹为空")}</div>;
      }
      return entries.map((entry) => {
        const checked = isSource && selectedPaths.includes(entry.rel_path);
        return (
          <div
            key={entry.rel_path}
            className={`ft-entry-row ${checked ? "is-selected" : ""}`}
            onClick={() => {
              if (isSource) toggleSelect(entry.rel_path);
              else if (entry.is_dir) setRelPath(entry.rel_path);
            }}
            onDoubleClick={() => {
              if (entry.is_dir) {
                setRelPath(entry.rel_path);
                if (isSource) setSelectedPaths([]);
              }
            }}
          >
            {isSource && (
              <input
                type="checkbox"
                checked={checked}
                onChange={() => toggleSelect(entry.rel_path)}
                onClick={(e) => e.stopPropagation()}
              />
            )}
            {entry.is_dir ? <Folder size={15} /> : <FileIcon size={15} />}
            <span className="ft-entry-name" title={entry.name}>
              {entry.name}
            </span>
            <span className="ft-entry-size">{entry.is_dir ? tr("文件夹") : formatBytes(entry.size)}</span>
          </div>
        );
      });
    };

    return (
      <div className={`ft-pane ${isSource ? "is-source" : ""}`}>
        <div className="ft-pane-header">
          <div className="ft-pane-title-row">
            <span className="ft-pane-title">
              {isLocal ? (isHostMode ? <Server size={15} /> : <Laptop size={15} />) : isHostMode ? <Laptop size={15} /> : <Server size={15} />}
              <span>
                {paneRole} · {paneName}
              </span>
            </span>
            <span className="ft-role-badge">{isSource ? tr("源端") : tr("目标端")}</span>
          </div>

          <div className="ft-root-controls">
            <select
              className="ft-root-select"
              value={rootID}
              disabled={roots.length === 0}
              onChange={(e) => {
                setRootID(e.target.value);
                setRelPath("");
                if (isSource) setSelectedPaths([]);
              }}
            >
              {roots.length === 0 ? (
                <option value="">{tr("暂无共享目录")}</option>
              ) : (
                roots.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.name} ({r.path})
                  </option>
                ))
              )}
            </select>
            {isLocal && nativeAvailable() && (
              <button type="button" className="icon-button" title={tr("添加本机共享目录…")} onClick={addLocalRoot}>
                <FolderPlus size={15} />
              </button>
            )}
            <button
              type="button"
              className="icon-button"
              title={tr("刷新目录")}
              onClick={() =>
                isLocal
                  ? rootID
                    ? void loadLocalDir(rootID, relPath)
                    : void loadLocalRoots()
                  : rootID && !remoteOffline
                    ? void loadRemoteDir(effectivePeerID, rootID, relPath)
                    : void loadRemoteRoots(effectivePeerID)
              }
            >
              <RefreshCw size={14} />
            </button>
          </div>

          {listing.total_bytes > 0 && (
            <div className="ft-disk-wrap">
              <div className="ft-disk-label">
                <span>{tr("剩余 {0}", formatBytes(listing.free_bytes))}</span>
                <span>{tr("共 {0}", formatBytes(listing.total_bytes))}</span>
              </div>
              <div className="ft-disk-bar">
                <div className={`ft-disk-fill ${lowSpace ? "is-low" : ""}`} style={{ width: `${usedRatio}%` }} />
              </div>
            </div>
          )}
        </div>

        <div className="ft-breadcrumb">
          <button
            type="button"
            className="ft-back-btn"
            disabled={!relPath}
            title={tr("返回上级")}
            onClick={goUp}
          >
            <ArrowLeft size={13} />
            <span>{tr("返回上级")}</span>
          </button>
          <span className="ft-crumb-sep" aria-hidden="true" />
          <button
            type="button"
            disabled={!relPath}
            onClick={() => {
              setRelPath("");
              if (isSource) setSelectedPaths([]);
            }}
          >
            /
          </button>
          {crumbs.map((seg, idx) => {
            const target = crumbs.slice(0, idx + 1).join("/");
            return (
              <React.Fragment key={target}>
                <ChevronRight size={13} />
                <button
                  type="button"
                  onClick={() => {
                    setRelPath(target);
                    if (isSource) setSelectedPaths([]);
                  }}
                >
                  {seg}
                </button>
              </React.Fragment>
            );
          })}
        </div>

        {isSource && entries.length > 0 && (
          <div className="ft-select-bar">
            <label className="ft-select-all">
              <input type="checkbox" checked={allSelected} onChange={toggleSelectAll} />
              <span>{tr("全选")}</span>
            </label>
            <span className="ft-entry-size">
              {selectedPaths.length}/{entries.length}
            </span>
          </div>
        )}

        <div className="ft-list">{renderBody()}</div>
      </div>
    );
  };

  return (
    <section className="ft-shell" aria-label={tr("跨机传输")}>
      <div className="ft-top-bar">
        <div className="section-title">
          <h3>{tr("跨机传输")}</h3>
          <p>{tr("在已授权目录之间加密直传文件（自动校验完整性，不会删除原文件）。")}</p>
        </div>
        <div className="ft-toolbar">
          {isHostMode && peers.length > 0 && (
            <select
              className="ft-peer-select"
              aria-label={tr("选择目标设备")}
              value={effectivePeerID}
              onChange={(e) => void handlePeerChange(e.target.value)}
            >
              {peers.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.online ? tr("已连接") : tr("离线")})
                </option>
              ))}
            </select>
          )}
          <button type="button" onClick={() => setManagingRoots((v) => !v)}>
            <HardDrive size={14} />
            {managingRoots ? tr("收起共享区") : tr("管理共享区")}
            <span className="remote-pair-count">{localRoots.length}</span>
          </button>
        </div>
      </div>

      {managingRoots && (
        <div className="settings-card">
          {localRoots.length === 0 ? (
            <div className="wl-empty-row">{tr("尚未添加本机共享目录")}</div>
          ) : (
            localRoots.map((r) => (
              <div className="settings-row" key={r.id}>
                <div className="wl-peer-lead">
                  <span className="wl-peer-icon">
                    <HardDrive size={16} strokeWidth={1.75} />
                  </span>
                  <span className="settings-row-copy">
                    <strong>{r.name}</strong>
                    <small>
                      {r.path}
                      {r.total_bytes > 0
                        ? ` · ${tr("剩余 {0} / 共 {1}", formatBytes(r.free_bytes), formatBytes(r.total_bytes))}`
                        : ""}
                    </small>
                  </span>
                </div>
                <button type="button" disabled={busy} onClick={() => removeLocalRoot(r)}>
                  <Trash2 size={14} />
                  {tr("移除授权")}
                </button>
              </div>
            ))
          )}
          <div className="wl-card-footer">
            <button type="button" className="primary" disabled={busy || !nativeAvailable()} onClick={addLocalRoot}>
              <FolderPlus size={14} />
              {tr("添加本机共享目录…")}
            </button>
          </div>
        </div>
      )}

      <div className="ft-dual-grid">
        {renderPane(leftSide)}

        <div className="ft-swap-col">
          <button
            type="button"
            className="ft-swap-btn"
            title={tr("对调传输方向")}
            aria-label={tr("对调传输方向")}
            onClick={swapDirection}
          >
            <ArrowLeftRight size={17} />
          </button>
          <span className="ft-swap-label">{tr("对调")}</span>
        </div>

        {renderPane(rightSide)}
      </div>

      <div className="ft-action-bar">
        <div className="ft-action-summary">
          <strong>
            {selectedPaths.length > 0
              ? tr("已选择 {0} 项 · {1} → {2}", selectedPaths.length, sourceLabel, destLabel)
              : tr("在左侧源端勾选文件或文件夹（双击文件夹可进入子目录）")}
          </strong>
          <small>{tr("自动校验 SHA-256，原文件保持不变。")}</small>
        </div>
        <div className="wl-row-actions">
          <button
            type="button"
            className="primary"
            disabled={busy || selectedPaths.length === 0 || !canTransfer}
            onClick={startTransfer}
          >
            <ArrowRight size={15} />
            {tr("开始传输")}
          </button>
        </div>
      </div>

      {activeJob && (
        <div className="ft-progress-card" role="status">
          <div className="ft-progress-head">
            <span>
              {activeJob.state === "running"
                ? tr("正在传输：{0}", activeJob.current_file || "…")
                : activeJob.state === "completed"
                  ? tr("最近任务已完成（{0} 个文件 · {1}）", activeJob.files_done, formatBytes(activeJob.bytes_done))
                  : activeJob.state === "canceled"
                    ? tr("传输已取消")
                    : tr("传输失败：{0}", activeJob.error || "")}
            </span>
            <div className="wl-row-actions">
              {activeJob.speed_bps > 0 && activeJob.state === "running" && (
                <small>{formatBytes(activeJob.speed_bps)}/s</small>
              )}
              {activeJob.state === "running" ? (
                <button type="button" className="icon-button" title={tr("取消传输")} onClick={() => cancelJob(activeJob.job_id)}>
                  <X size={15} />
                </button>
              ) : (
                <button
                  type="button"
                  className="icon-button"
                  title={tr("关闭提示")}
                  onClick={() => setDismissedJobID(activeJob.job_id)}
                >
                  <X size={15} />
                </button>
              )}
            </div>
          </div>
          {activeJob.bytes_total > 0 && (
            <div className="ft-progress-track">
              <div
                className="ft-progress-fill"
                style={{ width: `${Math.min(100, Math.round((activeJob.bytes_done / activeJob.bytes_total) * 100))}%` }}
              />
            </div>
          )}
        </div>
      )}

      {notice && <p role="status">{notice}</p>}
      {error && <p className="error-message" role="alert">{error}</p>}
    </section>
  );
}
