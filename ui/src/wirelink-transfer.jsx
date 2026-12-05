import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Archive,
  ArrowLeftRight,
  ChevronRight,
  Copy,
  File as FileIcon,
  Folder,
  FolderOpen,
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
import { rememberClientProjectName } from "./workspace-state.mjs";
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

export function FileTransferPanel({ onConfirm }) {
  const tr = useTranslation();
  const remote = isRemoteClient();
  const ctx = getClientContext();
  const wireLinkConnected = Boolean(remote && ctx.wirelink_direct);

  const [localMeta, setLocalMeta] = useState({ os: "", host_name: "", roots: [] });
  const [remoteMeta, setRemoteMeta] = useState({ os: "", host_name: "", roots: [] });
  const [localRootID, setLocalRootID] = useState("");
  const [remoteRootID, setRemoteRootID] = useState("");
  const [localPath, setLocalPath] = useState("");
  const [remotePath, setRemotePath] = useState("");
  const [localListing, setLocalListing] = useState({ entries: [], free_bytes: 0, total_bytes: 0 });
  const [remoteListing, setRemoteListing] = useState({ entries: [], free_bytes: 0, total_bytes: 0 });

  // Direction: "local_to_remote" (Left=Local -> Right=Remote) or "remote_to_local" (swapped!)
  const [direction, setDirection] = useState("local_to_remote");
  const [selectedPaths, setSelectedPaths] = useState([]);
  const [jobs, setJobs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [managingRoots, setManagingRoots] = useState(false);
  const mounted = useRef(true);

  const loadRoots = useCallback(async () => {
    try {
      const l = await api("/client/transfer/local/roots");
      if (!mounted.current) return;
      setLocalMeta(l);
      setLocalRootID((prev) => (l.roots?.some((r) => r.id === prev) ? prev : l.roots?.[0]?.id || ""));
      if (wireLinkConnected) {
        const r = await api("/client/transfer/remote/roots");
        if (!mounted.current) return;
        setRemoteMeta(r);
        setRemoteRootID((prev) => (r.roots?.some((x) => x.id === prev) ? prev : r.roots?.[0]?.id || ""));
      }
      setError("");
    } catch (e) {
      if (mounted.current) setError(e.message || tr("无法加载传输目录"));
    } finally {
      if (mounted.current) setLoading(false);
    }
  }, [wireLinkConnected, tr]);

  const loadLocalDir = useCallback(async (rootID, rel) => {
    if (!rootID) return;
    try {
      const q = new URLSearchParams({ root: rootID, path: rel || "" });
      const data = await api(`/client/transfer/local/list?${q.toString()}`);
      if (mounted.current) setLocalListing(data);
    } catch (e) {
      if (mounted.current) setError(e.message);
    }
  }, []);

  const loadRemoteDir = useCallback(async (rootID, rel) => {
    if (!rootID || !wireLinkConnected) return;
    try {
      const q = new URLSearchParams({ root: rootID, path: rel || "" });
      const data = await api(`/client/transfer/remote/list?${q.toString()}`);
      if (mounted.current) setRemoteListing(data);
    } catch (e) {
      if (mounted.current) setError(e.message);
    }
  }, [wireLinkConnected]);

  useEffect(() => {
    mounted.current = true;
    void loadRoots();
    return () => {
      mounted.current = false;
    };
  }, [loadRoots]);

  useEffect(() => {
    if (localRootID) void loadLocalDir(localRootID, localPath);
  }, [localRootID, localPath, loadLocalDir]);

  useEffect(() => {
    if (remoteRootID && wireLinkConnected) void loadRemoteDir(remoteRootID, remotePath);
  }, [remoteRootID, remotePath, wireLinkConnected, loadRemoteDir]);

  const viewRef = useRef({ localRootID, localPath, remoteRootID, remotePath });
  viewRef.current = { localRootID, localPath, remoteRootID, remotePath };

  // Subscribe to SSE live transfer progress when connected (kept stable across directory browsing).
  useEffect(() => {
    if (!wireLinkConnected) return;
    const es = new EventSource(runtimeURL("/client/transfer/jobs/events"));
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
        if (prog.state === "completed") {
          const cur = viewRef.current;
          void loadLocalDir(cur.localRootID, cur.localPath);
          void loadRemoteDir(cur.remoteRootID, cur.remotePath);
          if (prog.mode === "archive_move" && prog.freed_bytes > 0) {
            setNotice(tr("归档迁移完成，原文件已安全移入系统废纸篓，清空后可释放 {0}。", formatBytes(prog.freed_bytes)));
          } else {
            setNotice(tr("文件复制完成，已通过 SHA-256 完整性校验。"));
          }
        }
      } catch {
        /* ignore */
      }
    });
    return () => es.close();
  }, [wireLinkConnected, loadLocalDir, loadRemoteDir, tr]);

  const addLocalRoot = async () => {
    setBusy(true);
    setError("");
    try {
      let chosen = "";
      if (nativeAvailable()) {
        chosen = await native("chooseFolder");
      }
      if (!chosen) return;
      const added = await api("/client/transfer/local/roots", { path: chosen, writable: true });
      await loadRoots();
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
      await api(`/client/transfer/local/roots/${encodeURIComponent(root.id)}`, undefined, "DELETE");
      await loadRoots();
    } catch (e) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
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

  const startTransfer = async (mode) => {
    if (selectedPaths.length === 0 || busy) return;
    const isLocalSrc = direction === "local_to_remote";
    if (mode === "archive_move") {
      const ok = await onConfirm?.({
        title: tr("确认归档迁移？"),
        body: tr("将把选中的 {0} 项传输到目标端并校验 SHA-256 哈希；100% 校验无误后，源文件会安全移入原电脑废纸篓/回收站（不会直接永久删除）。", selectedPaths.length),
        confirm: tr("开始归档迁移"),
      });
      if (ok === false) return;
    }
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await api("/client/transfer/jobs", {
        direction,
        mode,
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
      await api(`/client/transfer/jobs/${encodeURIComponent(jobID)}/cancel`, {});
    } catch {
      /* ignore */
    }
  };

  const mountLocalToClaude = async () => {
    if (!nativeAvailable()) return;
    setBusy(true);
    setError("");
    try {
      const item = await native("shareLocalProject", { mode: "write" });
      if (item?.canceled) return;
      rememberClientProjectName(item);
      await api("/projects/open", { workspace: item.guest_path, add: false, activate: true });
      setNotice(tr("已通过零拷贝直连将该本机目录挂载给主机 Claude，主机硬盘 0 额外占用。"));
    } catch (e) {
      setError(e.message || tr("挂载目录给 Claude 失败"));
    } finally {
      setBusy(false);
    }
  };

  const activeJob = useMemo(() => jobs.find((j) => j.state === "running") || jobs[0] || null, [jobs]);

  const renderPane = (side) => {
    const isLocal = side === "local";
    const isSource = (direction === "local_to_remote" && isLocal) || (direction === "remote_to_local" && !isLocal);
    const meta = isLocal ? localMeta : remoteMeta;
    const rootID = isLocal ? localRootID : remoteRootID;
    const setRootID = isLocal ? setLocalRootID : setRemoteRootID;
    const relPath = isLocal ? localPath : remotePath;
    const setRelPath = isLocal ? setLocalPath : setRemotePath;
    const listing = isLocal ? localListing : remoteListing;
    const usedRatio =
      listing.total_bytes > 0 ? Math.min(100, Math.round(((listing.total_bytes - listing.free_bytes) / listing.total_bytes) * 100)) : 0;
    const lowSpace = listing.total_bytes > 0 && listing.free_bytes / listing.total_bytes < 0.15;
    const crumbs = relPath ? relPath.split("/").filter(Boolean) : [];

    return (
      <div className={`ft-pane ${isSource ? "is-source" : ""}`}>
        <div className="ft-pane-header">
          <div className="ft-pane-title-row">
            <span className="ft-pane-title">
              {isLocal ? <Laptop size={15} /> : <Server size={15} />}
              <span>
                {isLocal ? tr("本机") : tr("主机")} · {meta.host_name || osLabel(meta.os)}
              </span>
            </span>
            <span className="ft-role-badge">{isSource ? tr("源端") : tr("目标端")}</span>
          </div>

          <div className="ft-root-controls">
            <select
              className="ft-root-select"
              value={rootID}
              onChange={(e) => {
                setRootID(e.target.value);
                setRelPath("");
                if (isSource) setSelectedPaths([]);
              }}
            >
              {(meta.roots || []).map((r) => (
                <option key={r.id} value={r.id}>
                  {r.name} ({r.path})
                </option>
              ))}
            </select>
            {isLocal && nativeAvailable() && (
              <button type="button" className="icon-button" title={tr("添加本机授权目录")} onClick={addLocalRoot}>
                <FolderPlus size={15} />
              </button>
            )}
            <button
              type="button"
              className="icon-button"
              title={tr("刷新目录")}
              onClick={() => (isLocal ? loadLocalDir(rootID, relPath) : loadRemoteDir(rootID, relPath))}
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

        <div className="ft-list">
          {(listing.entries || []).length === 0 ? (
            <div className="ft-pane-empty">{tr("当前文件夹为空")}</div>
          ) : (
            (listing.entries || []).map((entry) => {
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
            })
          )}
        </div>

        {isLocal && wireLinkConnected && nativeAvailable() && (
          <div className="ft-pane-foot">
            <button type="button" className="quiet-button" disabled={busy} onClick={mountLocalToClaude}>
              <FolderOpen size={14} />
              {tr("冷存储直挂给 Claude（零拷贝）")}
            </button>
          </div>
        )}
      </div>
    );
  };

  // Host-side view (when not currently connected outbound as a WireLink companion):
  // clean native Cage authorized transfer roots manager!
  if (!wireLinkConnected) {
    const roots = localMeta.roots || [];
    return (
      <section className="wl-section" aria-label={tr("跨机传输")}>
        <div className="section-title">
          <h3>{tr("跨机传输与存储站")}</h3>
          <p>
            {tr("管理允许与已配对副机直传文件的本机授权目录。传输走加密内网宿主机直连，不经过虚拟机与代理。")}
          </p>
        </div>

        {loading ? (
          <div className="settings-card">
            <div className="settings-row">
              <LoaderCircle className="spin" size={16} />
              <span>{tr("正在加载授权目录…")}</span>
            </div>
          </div>
        ) : (
          <>
            <div className="wl-heading-row">
              <h4>
                {tr("本机已授权传输目录")}
                <span className="remote-pair-count">{roots.length}</span>
              </h4>
            </div>
            <div className="settings-card">
              {roots.length === 0 ? (
                <div className="wl-empty-row">{tr("尚未授权任何目录。点击下方按钮选择一个本机目录即可开放给已配对的副机。")}</div>
              ) : (
                roots.map((r) => (
                  <div className="settings-row" key={r.id}>
                    <div className="wl-peer-lead">
                      <span className="wl-peer-icon">
                        <HardDrive size={16} strokeWidth={1.75} />
                      </span>
                      <span className="settings-row-copy">
                        <strong>{r.name}</strong>
                        <small>
                          {r.path} · {tr("剩余 {0} / 共 {1}", formatBytes(r.free_bytes), formatBytes(r.total_bytes))}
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
                  <FolderPlus size={15} />
                  {tr("添加本机授权目录…")}
                </button>
                <span className="field-help">
                  {tr("系统目录、SSH 密钥与 Cage 配置目录默认禁止访问；在已连接的副机上可打开双栏互传面板。")}
                </span>
              </div>
            </div>
          </>
        )}

        {notice && <p role="status">{notice}</p>}
        {error && <p className="error-message" role="alert">{error}</p>}
      </section>
    );
  }

  // Dual-pane transfer view on a connected WireLink companion:
  const leftSide = direction === "local_to_remote" ? "local" : "remote";
  const rightSide = direction === "local_to_remote" ? "remote" : "local";

  return (
    <section className="ft-shell" aria-label={tr("跨机传输与存储站")}>
      <div className="section-title">
        <h3>{tr("跨机传输与存储站")}</h3>
        <p>
          {tr("双端宿主机经加密内网直传，不经过虚拟机与代理。可将小硬盘主机的冷文件安全归档到本机大硬盘释放空间。")}
        </p>
      </div>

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
              ? tr("已选择 {0} 项 · {1} → {2}", selectedPaths.length, leftSide === "local" ? tr("本机") : tr("主机"), rightSide === "local" ? tr("本机") : tr("主机"))
              : tr("在左侧源端勾选文件或文件夹（双击文件夹可进入子目录）")}
          </strong>
          <small>{tr("仅在已授权目录内操作，传输自动校验 SHA-256，归档迁移后源文件移入废纸篓而非永久删除。")}</small>
        </div>
        <div className="wl-row-actions">
          <button type="button" disabled={busy || selectedPaths.length === 0} onClick={() => startTransfer("copy")}>
            <Copy size={14} />
            {tr("复制过去")}
          </button>
          <button
            type="button"
            className="primary"
            disabled={busy || selectedPaths.length === 0}
            onClick={() => startTransfer("archive_move")}
          >
            <Archive size={14} />
            {tr("归档迁移（释放空间）")}
          </button>
          <button type="button" className="quiet-button" onClick={() => setManagingRoots((v) => !v)}>
            {managingRoots ? tr("收起授权管理") : tr("管理本机授权目录")}
          </button>
        </div>
      </div>

      {managingRoots && (
        <div className="settings-card">
          {(localMeta.roots || []).map((r) => (
            <div className="settings-row" key={r.id}>
              <span className="settings-row-copy">
                <strong>{r.name}</strong>
                <small>{r.path}</small>
              </span>
              <button type="button" disabled={busy} onClick={() => removeLocalRoot(r)}>
                <Trash2 size={14} />
                {tr("移除授权")}
              </button>
            </div>
          ))}
          <div className="wl-card-footer">
            <button type="button" disabled={busy || !nativeAvailable()} onClick={addLocalRoot}>
              <FolderPlus size={14} />
              {tr("添加本机授权目录…")}
            </button>
          </div>
        </div>
      )}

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
              {activeJob.state === "running" && (
                <button type="button" className="icon-button" title={tr("取消传输")} onClick={() => cancelJob(activeJob.job_id)}>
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
