import { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { revealItemInDir } from "@tauri-apps/plugin-opener";
import {
  AlertTriangle,
  Check,
  Eye,
  FolderOpen,
  Lock,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import {
  AppModal,
  AppTooltip,
  DonutStorageChart,
  NoticeBanner,
} from "../components/Visuals";
import type {
  CacheCleanPreviewReport,
  CacheRiskLevel,
  CleanCacheReport,
  FullScanReport,
} from "../types";
import { formatBytes, maskPath } from "../utils";

export function CachesPage({
  report,
  privacyMask,
  searchQuery = "",
  onAfterClean,
  isDark,
  cardCls,
  subtleCls,
  dividerCls,
  ghostBtnCls,
  primaryBtnCls,
  textSecondary,
  textMuted,
}: {
  report: FullScanReport;
  privacyMask: boolean;
  searchQuery?: string;
  onAfterClean: () => Promise<void>;
  isDark: boolean;
  cardCls: string;
  subtleCls: string;
  dividerCls: string;
  ghostBtnCls: string;
  primaryBtnCls: string;
  textSecondary: string;
  textMuted: string;
}) {
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [cleanResult, setCleanResult] = useState<CleanCacheReport | null>(null);
  const [cleanErr, setCleanErr] = useState<string | null>(null);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewMode, setPreviewMode] = useState<"selected" | "recommended_safe">(
    "recommended_safe",
  );
  const [previewReport, setPreviewReport] =
    useState<CacheCleanPreviewReport | null>(null);
  const [previewErr, setPreviewErr] = useState<string | null>(null);

  useEffect(() => {
    const validIds = new Set(
      report.cache_report.items
        .filter(
          (i) =>
            i.risk_level !== "ProtectedAsset" && i.risk_level !== "Restricted",
        )
        .map((i) => i.id),
    );
    setSelectedIds((prev) => {
      const next = new Set(Array.from(prev).filter((id) => validIds.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [report.cache_report.items]);

  const safe = report.cache_report.total_safe_cache_bytes;
  const orphan = report.cache_report.total_orphan_bytes;
  const prot = report.cache_report.total_protected_bytes;
  const totalAll = Math.max(1, safe + orphan + prot);

  const toggleItem = (id: string, risk: CacheRiskLevel) => {
    if (risk === "ProtectedAsset" || risk === "Restricted") return;
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectAllSafe = () => {
    const ids = report.cache_report.items
      .filter((i) => i.risk_level === "SafeCache" && i.size_bytes > 0)
      .map((i) => i.id);
    setSelectedIds(new Set(ids));
  };

  const selectedItems = report.cache_report.items.filter((i) =>
    selectedIds.has(i.id),
  );
  const selectedBytes = selectedItems.reduce((s, i) => s + i.size_bytes, 0);
  const selectedOrphans = selectedItems.filter(
    (i) => i.risk_level === "OrphanResidue",
  );
  const protectedAndExcludedItems = report.cache_report.items.filter(
    (i) =>
      i.risk_level === "ProtectedAsset" ||
      i.risk_level === "Restricted" ||
      (i.risk_level === "OrphanResidue" && !selectedIds.has(i.id)),
  );

  const openDryRunPreview = async () => {
    const hasSelected = selectedItems.length > 0;
    const targetItems = hasSelected
      ? selectedItems
      : report.cache_report.items.filter(
          (i) => i.risk_level === "SafeCache" && i.size_bytes > 0,
        );
    setPreviewMode(hasSelected ? "selected" : "recommended_safe");
    setPreviewErr(null);
    setPreviewReport(null);
    setPreviewOpen(true);

    if (targetItems.length === 0) {
      setPreviewReport({
        items: [],
        skipped_items: [],
        estimated_free_bytes: 0,
        total_files: 0,
        total_paths: 0,
      });
      return;
    }

    setPreviewLoading(true);
    try {
      const res = await invoke<CacheCleanPreviewReport>(
        "preview_cache_clean_cmd",
        {
          ids: targetItems.map((i) => i.id),
        },
      );
      setPreviewReport(res);
    } catch (e) {
      setPreviewErr(String(e));
    } finally {
      setPreviewLoading(false);
    }
  };

  const executeClean = async () => {
    if (selectedItems.length === 0 || cleaning) return;
    setCleaning(true);
    setCleanResult(null);
    setCleanErr(null);
    try {
      const res = await invoke<CleanCacheReport>("clean_cache_items_cmd", {
        ids: selectedItems.map((i) => i.id),
      });
      setSelectedIds(new Set());
      setConfirmOpen(false);
      setCleanResult(res);
      await onAfterClean();
    } catch (e) {
      setConfirmOpen(false);
      setCleanErr(String(e));
    } finally {
      setCleaning(false);
    }
  };

  const riskBadge = (risk: CacheRiskLevel) => {
    switch (risk) {
      case "SafeCache":
        return {
          label: "安全缓存",
          color: "#34D399",
          cls: isDark
            ? "bg-emerald-400/15 text-emerald-300"
            : "bg-emerald-50 text-emerald-700",
        };
      case "OrphanResidue":
        return {
          label: "疑似卸载残留",
          color: "#FBBF24",
          cls: isDark
            ? "bg-amber-400/15 text-amber-300"
            : "bg-amber-50 text-amber-700",
        };
      case "ProtectedAsset":
        return {
          label: "受保护资产",
          color: "#A1A1AA",
          cls: isDark
            ? "bg-white/[0.07] text-zinc-300"
            : "bg-zinc-100 text-zinc-700",
        };
      case "Restricted":
        return {
          label: "受限禁止",
          color: "#F87171",
          cls: isDark
            ? "bg-red-400/15 text-red-300"
            : "bg-red-50 text-red-700",
        };
    }
  };

  return (
    <div className="space-y-4 pb-16">
      {/* 顶部：左侧 SVG 环形占比图 + 右侧分类图例 */}
      <div className={`${cardCls} flex flex-wrap items-center gap-6 p-5`}>
        <DonutStorageChart
          isDark={isDark}
          centerValue={formatBytes(safe)}
          centerLabel="可安全释放"
          segments={[
            { value: safe, color: "#34D399" },
            { value: orphan, color: "#FBBF24" },
            { value: prot, color: "#A1A1AA" },
          ]}
        />

        <div className="min-w-56 flex-1 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-[15px] font-semibold">存储空间分布</h3>
              <p className={`mt-0.5 text-xs tabular-nums ${textMuted}`}>
                已扫描总计 {formatBytes(safe + orphan + prot)} ·
                会话记录、插件配置与模型权重已默认锁定且不勾选
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void openDryRunPreview()}
                className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-semibold ${ghostBtnCls}`}
              >
                <Eye className="h-3.5 w-3.5" />
                <span>只预览清理清单</span>
              </button>
              <button
                type="button"
                onClick={selectAllSafe}
                className={`rounded-lg px-2.5 py-1 text-xs font-semibold ${ghostBtnCls}`}
              >
                全选安全缓存
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2 text-xs sm:grid-cols-3">
            <div className={`rounded-lg px-3 py-2 ${subtleCls}`}>
              <div className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-emerald-400" />
                <span className={textSecondary}>安全缓存</span>
              </div>
              <div className="mt-1 font-semibold tabular-nums">
                {formatBytes(safe)}
              </div>
            </div>
            <div className={`rounded-lg px-3 py-2 ${subtleCls}`}>
              <div className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-amber-400" />
                <span className={textSecondary}>孤儿残留</span>
              </div>
              <div className="mt-1 font-semibold tabular-nums">
                {formatBytes(orphan)}
              </div>
            </div>
            <div className={`rounded-lg px-3 py-2 ${subtleCls}`}>
              <div className="flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-zinc-400" />
                <span className={textSecondary}>受保护资产</span>
              </div>
              <div className="mt-1 font-semibold tabular-nums">
                {formatBytes(prot)}
              </div>
            </div>
          </div>
        </div>
      </div>

      {cleanResult && (
        <NoticeBanner
          tone="ok"
          isDark={isDark}
          onClose={() => setCleanResult(null)}
        >
          <div className="space-y-1.5">
            <div className="font-semibold tabular-nums">
              已安全移入回收站 {cleanResult.cleaned_ids.length} 项，释放{" "}
              {formatBytes(cleanResult.freed_bytes)}
              {cleanResult.snapshot_id
                ? `（审计快照：${cleanResult.snapshot_id}）`
                : ""}
            </div>
            {cleanResult.failed_items.length > 0 && (
              <div className="space-y-0.5 text-xs text-amber-400">
                {cleanResult.failed_items.map((fi, i) => (
                  <div key={i}>
                    已跳过 {maskPath(fi.path, privacyMask)}：{fi.reason}
                  </div>
                ))}
              </div>
            )}
          </div>
        </NoticeBanner>
      )}

      {cleanErr && (
        <NoticeBanner
          tone="danger"
          isDark={isDark}
          onClose={() => setCleanErr(null)}
        >
          清理未执行：{cleanErr}
        </NoticeBanner>
      )}

      {/* 缓存列表（带复选框、占比条与实时搜索过滤） */}
      <div className={`${cardCls} divide-y ${dividerCls} px-4`}>
        {(() => {
          const q = searchQuery.trim().toLowerCase();
          const filtered = report.cache_report.items.filter((item) => {
            if (!q) return true;
            return (
              item.display_name.toLowerCase().includes(q) ||
              item.owner_tool.toLowerCase().includes(q) ||
              item.description.toLowerCase().includes(q) ||
              item.paths.some((p) => p.toLowerCase().includes(q))
            );
          });
          if (filtered.length === 0) {
            return (
              <div className={`py-8 text-center text-xs ${textMuted}`}>
                {q ? `未找到匹配 “${searchQuery}” 的缓存项` : "未发现可清理缓存目录"}
              </div>
            );
          }
          return filtered.map((item) => {
          const rb = riskBadge(item.risk_level);
          const locked =
            item.risk_level === "ProtectedAsset" ||
            item.risk_level === "Restricted";
          const checked = selectedIds.has(item.id);
          const pct =
            item.size_bytes <= 0
              ? 0
              : Math.min(
                  100,
                  Math.max(1, Math.round((item.size_bytes / totalAll) * 100)),
                );

          return (
            <div
              key={item.id}
              className="flex items-center justify-between gap-4 py-3 text-xs"
            >
              <div className="flex min-w-0 flex-1 items-center gap-3">
                {locked ? (
                  <div
                    title="受保护资产已锁定，禁止选中清理"
                    className={`flex h-5 w-5 shrink-0 items-center justify-center rounded border ${
                      isDark
                        ? "border-white/[0.08] bg-[#1C2028] text-zinc-500"
                        : "border-zinc-200 bg-zinc-100 text-zinc-400"
                    }`}
                  >
                    <Lock className="h-3 w-3" />
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => toggleItem(item.id, item.risk_level)}
                    className={`flex h-5 w-5 shrink-0 items-center justify-center rounded border transition ${
                      checked
                        ? isDark
                          ? "border-[#5A84EB] bg-[#5A84EB] text-white"
                          : "border-[#3A62C4] bg-[#3A62C4] text-white"
                        : isDark
                          ? "border-white/[0.16] bg-[#1B1F28] hover:border-white/[0.3]"
                          : "border-zinc-300 bg-white hover:border-zinc-500"
                    }`}
                  >
                    {checked && <Check className="h-3.5 w-3.5" />}
                  </button>
                )}

                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <AppTooltip
                      isDark={isDark}
                      content={
                        item.risk_level === "SafeCache"
                          ? "确定可再生的临时缓存或运行日志，勾选后可安全移入系统回收站，不影响配置与历史会话。"
                          : item.risk_level === "OrphanResidue"
                            ? "对应软件可执行文件未检出但目录占用了空间（可能是已卸载遗留），默认不勾选，请确认无需保留后再清理。"
                            : item.risk_level === "ProtectedAsset"
                              ? "包含模型权重、对话历史、知识库或配置文件本体，已强制锁定禁止勾选清理，防止误删不可逆资产。"
                              : "当前目录存在权限限制或进程占用，禁止自动清理。"
                      }
                    >
                      <span
                        className={`cursor-help rounded px-2 py-0.5 text-xs font-semibold ${rb.cls}`}
                      >
                        {rb.label}
                      </span>
                    </AppTooltip>
                    <span className="text-[13px] font-semibold">
                      {item.display_name}
                    </span>
                    {item.hardlink_deduped && (
                      <AppTooltip
                        isDark={isDark}
                        content="已通过 NTFS / POSIX 文件系统底层 File-ID 去重统计：共享同一个硬链接的多个文件只计算 1 次真实物理磁盘占用，避免 pnpm / Hugging Face 体积虚高。"
                      >
                        <span
                          className={`cursor-help rounded px-2 py-0.5 text-xs font-semibold ${
                            isDark
                              ? "bg-white/[0.08] text-zinc-200"
                              : "bg-zinc-200/80 text-zinc-800"
                          }`}
                        >
                          硬链接去重
                        </span>
                      </AppTooltip>
                    )}
                  </div>
                  <div className={textSecondary}>{item.description}</div>
                  <div className={`truncate ${textSecondary}`}>
                    <span className="select-text font-mono">
                      {maskPath(item.paths.join(" | "), privacyMask)}
                    </span>{" "}
                    ·{" "}
                    <span className={`tabular-nums ${textMuted}`}>{item.file_count} 文件</span>
                  </div>
                </div>
              </div>

              <div className="flex shrink-0 items-center gap-3">
                <div className="w-32 space-y-1">
                  <div className="flex items-center justify-between tabular-nums">
                    <span className="font-semibold">
                      {formatBytes(item.size_bytes)}
                    </span>
                    <span className={`text-xs ${textMuted}`}>{pct}%</span>
                  </div>
                  <div
                    className={`h-1.5 w-full overflow-hidden rounded-full ${
                      isDark ? "bg-[#1C2028]" : "bg-zinc-200"
                    }`}
                  >
                    <div
                      className="h-full rounded-full"
                      style={{ width: `${pct}%`, backgroundColor: rb.color }}
                    />
                  </div>
                </div>

                {item.paths[0] && (
                  <button
                    type="button"
                    onClick={() => {
                      void revealItemInDir(item.paths[0]).catch((e) =>
                        setCleanErr(`打开目录失败：${String(e)}`),
                      );
                    }}
                    className={`inline-flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-semibold ${ghostBtnCls}`}
                  >
                    <FolderOpen className="h-3.5 w-3.5" />
                    <span>打开目录</span>
                  </button>
                )}
              </div>
            </div>
          );
          });
        })()}
      </div>

      {/* 底部选中体积悬浮操作栏 */}
      {selectedItems.length > 0 && (
        <div
          className={`sticky bottom-0 flex items-center justify-between gap-4 rounded-xl border px-4 py-3 shadow-[0_8px_24px_-6px_rgba(15,23,42,0.18)] ${
            isDark
              ? "border-white/[0.12] bg-[#15181F]/95 backdrop-blur-md"
              : "border-zinc-300 bg-white/95 backdrop-blur"
          }`}
        >
          <div className="text-xs">
            <span className="font-semibold tabular-nums">
              已选 {selectedItems.length} 项
            </span>
            <span className={`mx-2 ${textMuted}`}>·</span>
            <span>
              共{" "}
              <strong className="font-semibold tabular-nums text-emerald-400">
                {formatBytes(selectedBytes)}
              </strong>
            </span>
            {selectedOrphans.length > 0 && (
              <span className="ml-2 text-amber-400">
                （含 {selectedOrphans.length} 项孤儿残留）
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void openDryRunPreview()}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold ${ghostBtnCls}`}
            >
              <Eye className="h-3.5 w-3.5" />
              <span>只预览</span>
            </button>
            <button
              type="button"
              onClick={() => setSelectedIds(new Set())}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${ghostBtnCls}`}
            >
              清空选择
            </button>
            <button
              type="button"
              disabled={cleaning}
              onClick={() => setConfirmOpen(true)}
              className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-1.5 text-xs font-semibold transition disabled:opacity-60 ${primaryBtnCls}`}
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>安全移入回收站</span>
            </button>
          </div>
        </div>
      )}

      {/* 只预览清单弹窗（Dry-Run，零写入） */}
      <AppModal
        open={previewOpen}
        onOpenChange={(open) => {
          if (!open) setPreviewOpen(false);
        }}
        isDark={isDark}
        maxWidthClass="max-w-2xl"
      >
        <div className="space-y-4 p-5 text-xs">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-start gap-3">
              <div
                className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${subtleCls} text-emerald-400`}
              >
                <Eye className="h-4.5 w-4.5" />
              </div>
              <div>
                <h3 className="text-[15px] font-semibold">
                  清理只读预览（不删除或移动任何文件）
                </h3>
                <p className={`mt-1 leading-relaxed ${textMuted}`}>
                  {previewMode === "selected"
                    ? "以下为当前已勾选项的实时路径校验与预计释放空间；会话记录、插件配置与模型权重已锁定排除。"
                    : "当前未勾选任何项，以下按「安全缓存」生成只读预演清单；会话记录、插件配置、模型权重及疑似残留默认不勾选。"}
                </p>
              </div>
            </div>
          </div>

          {previewErr && (
            <NoticeBanner tone="danger" isDark={isDark}>
              预览校验失败：{previewErr}
            </NoticeBanner>
          )}

          {previewLoading ? (
            <div
              className={`rounded-xl border p-6 text-center ${dividerCls} ${subtleCls} ${textMuted}`}
            >
              正在实时校验目标目录安全边界并统计预计释放空间...
            </div>
          ) : (
            previewReport && (
              <>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                  <div className={`rounded-lg px-3 py-2.5 ${subtleCls}`}>
                    <div className={textMuted}>预计可释放空间</div>
                    <div className="mt-1 text-base font-semibold tabular-nums text-emerald-400">
                      {formatBytes(previewReport.estimated_free_bytes)}
                    </div>
                  </div>
                  <div className={`rounded-lg px-3 py-2.5 ${subtleCls}`}>
                    <div className={textMuted}>涉及精确目录 / 文件</div>
                    <div className="mt-1 text-base font-semibold tabular-nums">
                      {previewReport.total_paths} 目录 · {previewReport.total_files}{" "}
                      文件
                    </div>
                  </div>
                  <div className={`rounded-lg px-3 py-2.5 ${subtleCls}`}>
                    <div className={textMuted}>默认跳过 / 锁定保护</div>
                    <div className="mt-1 text-base font-semibold tabular-nums">
                      {protectedAndExcludedItems.length} 项工作现场资产
                    </div>
                  </div>
                </div>

                {previewReport.items.length === 0 ? (
                  <div
                    className={`rounded-xl border p-5 text-center ${dividerCls} ${subtleCls} ${textMuted}`}
                  >
                    当前没有可清理的缓存目录（0 B 可释放）。
                  </div>
                ) : (
                  <div
                    className={`max-h-72 space-y-2.5 overflow-y-auto rounded-xl border p-3 ${dividerCls}`}
                  >
                    {previewReport.items.map((item) => {
                      const rb = riskBadge(item.risk_level);
                      return (
                        <div
                          key={item.id}
                          className={`rounded-lg border p-3 ${dividerCls} ${subtleCls}`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className={`rounded px-2 py-0.5 text-xs font-semibold ${rb.cls}`}
                              >
                                {rb.label}
                              </span>
                              <span className="text-[13px] font-semibold">
                                {item.display_name}
                              </span>
                              {item.hardlink_deduped && (
                                <span
                                  className={`rounded px-1.5 py-0.5 text-[11px] font-semibold ${
                                    isDark
                                      ? "bg-white/[0.08] text-zinc-300"
                                      : "bg-zinc-200 text-zinc-700"
                                  }`}
                                >
                                  硬链接去重
                                </span>
                              )}
                            </div>
                            <span className="font-semibold tabular-nums text-emerald-400">
                              预计释放 {formatBytes(item.total_bytes)}（
                              {item.total_files} 文件）
                            </span>
                          </div>

                          <div className="mt-2 space-y-1.5">
                            {item.paths.map((pe, idx) => (
                              <div
                                key={`${pe.path}-${idx}`}
                                className={`flex items-center justify-between gap-2 rounded border px-2.5 py-1.5 ${
                                  isDark
                                    ? "border-white/[0.06] bg-[#15181E]"
                                    : "border-zinc-200/80 bg-white"
                                }`}
                              >
                                <div className="min-w-0 flex-1">
                                  <div
                                    className="select-text truncate font-mono text-xs"
                                    title={maskPath(pe.path, privacyMask)}
                                  >
                                    {maskPath(pe.path, privacyMask)}
                                  </div>
                                  {pe.blocked_reason && (
                                    <div className="mt-0.5 text-[11px] text-amber-400">
                                      {pe.blocked_reason}
                                    </div>
                                  )}
                                </div>
                                <div className="flex shrink-0 items-center gap-2">
                                  <span
                                    className={`tabular-nums ${textMuted}`}
                                  >
                                    {pe.blocked_reason
                                      ? "已跳过"
                                      : `${formatBytes(pe.size_bytes)} · ${pe.file_count} 文件`}
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() =>
                                      void revealItemInDir(pe.path).catch((e) =>
                                        setPreviewErr(
                                          `打开目录失败：${String(e)}`,
                                        ),
                                      )
                                    }
                                    className={`rounded px-2 py-0.5 text-[11px] font-semibold ${ghostBtnCls}`}
                                  >
                                    查看
                                  </button>
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}

                {protectedAndExcludedItems.length > 0 && (
                  <div
                    className={`rounded-xl border p-3 ${dividerCls} ${subtleCls}`}
                  >
                    <div className="flex items-center gap-1.5 font-semibold">
                      <ShieldCheck className="h-4 w-4 text-emerald-400" />
                      <span>
                        已默认排除且不勾选（会话记录 / 插件配置 / 模型 / 未勾残留）
                      </span>
                    </div>
                    <div className={`mt-2 flex flex-wrap gap-1.5 ${textSecondary}`}>
                      {protectedAndExcludedItems.map((pi) => (
                        <span
                          key={pi.id}
                          title={maskPath(pi.paths.join(" | "), privacyMask)}
                          className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] ${
                            isDark
                              ? "border-white/[0.08] bg-[#15181E]"
                              : "border-zinc-200 bg-white"
                          }`}
                        >
                          <Lock className="h-3 w-3 text-zinc-400" />
                          <span>{pi.display_name}</span>
                          <span className={`tabular-nums ${textMuted}`}>
                            ({formatBytes(pi.size_bytes)})
                          </span>
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </>
            )
          )}

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
            <span className={textMuted}>
              真正清理前仍需二次确认，且仅移入系统回收站
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setPreviewOpen(false)}
                className={`rounded-lg px-3 py-1.5 font-semibold ${ghostBtnCls}`}
              >
                关闭（仅预览）
              </button>
              {previewMode === "recommended_safe" &&
                previewReport &&
                previewReport.items.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      const safeIds = previewReport.items
                        .filter(
                          (i) =>
                            i.risk_level === "SafeCache" && i.total_bytes > 0,
                        )
                        .map((i) => i.id);
                      setSelectedIds(new Set(safeIds));
                      setPreviewOpen(false);
                    }}
                    className={`rounded-lg px-3.5 py-1.5 font-semibold ${primaryBtnCls}`}
                  >
                    仅勾选这{" "}
                    {
                      previewReport.items.filter(
                        (i) =>
                          i.risk_level === "SafeCache" && i.total_bytes > 0,
                      ).length
                    }{" "}
                    项安全缓存
                  </button>
                )}
              {previewMode === "selected" &&
                previewReport &&
                previewReport.estimated_free_bytes > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      setPreviewOpen(false);
                      setConfirmOpen(true);
                    }}
                    className={`rounded-lg px-3.5 py-1.5 font-semibold ${primaryBtnCls}`}
                  >
                    前往确认移入回收站
                  </button>
                )}
            </div>
          </div>
        </div>
      </AppModal>

      {/* 清理二次确认弹窗（Radix Dialog） */}
      <AppModal
        open={confirmOpen}
        onOpenChange={(open) => {
          if (!open && !cleaning) setConfirmOpen(false);
        }}
        isDark={isDark}
        maxWidthClass="max-w-md"
      >
        <div className="space-y-4 p-5">
          <div className="flex items-start gap-3">
            <div
              className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${
                selectedOrphans.length > 0
                  ? "bg-amber-400/15 text-amber-400"
                  : `${subtleCls} text-emerald-400`
              }`}
            >
              {selectedOrphans.length > 0 ? (
                <AlertTriangle className="h-4.5 w-4.5" />
              ) : (
                <Trash2 className="h-4.5 w-4.5" />
              )}
            </div>
            <div>
              <h3 className="text-[15px] font-semibold">确认安全移入回收站</h3>
              <p className={`mt-1 text-xs leading-relaxed ${textSecondary}`}>
                即将将 {selectedItems.length} 项（约{" "}
                <strong className="tabular-nums">
                  {formatBytes(selectedBytes)}
                </strong>
                ）移入系统回收站，绝不执行永久删除。
              </p>
            </div>
          </div>

          {selectedOrphans.length > 0 && (
            <div
              className={`rounded-lg border p-3 text-xs ${
                isDark
                  ? "border-amber-400/30 bg-amber-400/10 text-amber-300"
                  : "border-amber-500/30 bg-amber-50 text-amber-800"
              }`}
            >
              <div className="font-semibold">包含孤儿残留目录提醒</div>
              <div className="mt-1">
                {selectedOrphans.map((o) => o.display_name).join("、")}{" "}
                可能保留旧工具的配置或离线记录。移入回收站后如确认需要仍可从回收站恢复。
              </div>
            </div>
          )}

          <div className="flex justify-end gap-2 text-xs">
            <button
              type="button"
              disabled={cleaning}
              onClick={() => setConfirmOpen(false)}
              className={`rounded-lg px-3 py-1.5 font-semibold disabled:opacity-40 ${ghostBtnCls}`}
            >
              取消
            </button>
            <button
              type="button"
              disabled={cleaning}
              onClick={executeClean}
              className={`rounded-lg px-3.5 py-1.5 font-semibold disabled:opacity-60 ${primaryBtnCls}`}
            >
              {cleaning ? "正在移入回收站..." : "确认移入回收站"}
            </button>
          </div>
        </div>
      </AppModal>
    </div>
  );
}
