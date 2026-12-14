import React, { useMemo, useState } from 'react';
import JSZip from 'jszip';
import { Check, Copy, Download, FileCode2, FolderArchive } from 'lucide-react';
import type { DeliverableFile } from '../types/nids';

interface DeliverablesViewProps {
  files: DeliverableFile[];
}

const CATEGORIES = [
  'All',
  'Python Backend',
  'Suricata Config & Rules',
  'Flask Frontend',
  'Test Data',
  'Documentation',
] as const;

export const DeliverablesView: React.FC<DeliverablesViewProps> = ({ files }) => {
  const [category, setCategory] = useState<(typeof CATEGORIES)[number]>('All');
  const [selectedPath, setSelectedPath] = useState<string>('backend/app.py');
  const [copied, setCopied] = useState(false);
  const [zipping, setZipping] = useState(false);

  const filteredFiles = useMemo(
    () => (category === 'All' ? files : files.filter((f) => f.category === category)),
    [files, category]
  );

  const activeFile = useMemo(
    () => files.find((f) => f.path === selectedPath) ?? filteredFiles[0] ?? null,
    [files, filteredFiles, selectedPath]
  );

  const handleCopyFile = async () => {
    if (!activeFile) return;
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard blocked
    }
  };

  const handleDownloadZip = async () => {
    setZipping(true);
    try {
      const zip = new JSZip();
      const root = zip.folder('netshield-nids-python');
      if (root) {
        for (const file of files) {
          root.file(file.path, file.content);
        }
      }
      const blob = await zip.generateAsync({ type: 'blob' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'netshield-nids-python-suricata-flask.zip';
      a.click();
      URL.revokeObjectURL(url);
    } finally {
      setZipping(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Header Banner */}
      <section className="bg-[#111927] border border-slate-800 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            Complete Python + Suricata + Flask Project Deliverables ({files.length} files)
          </h2>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl leading-relaxed">
            Every required internship deliverable — modular Python EVE parser, SQLite alert manager,
            safe response advisor, Flask REST API, standalone HTML/CSS/JS frontend,{' '}
            <span className="font-mono text-slate-300">suricata.yaml</span>,{' '}
            <span className="font-mono text-slate-300">netshield.rules</span>, labeled test EVE data,{' '}
            <span className="font-mono text-slate-300">requirements.txt</span>, README, and Project Report.
          </p>
        </div>

        <button
          type="button"
          disabled={zipping || files.length === 0}
          onClick={handleDownloadZip}
          className="px-4 py-2.5 text-xs font-medium rounded-md bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white transition-colors inline-flex items-center gap-2 self-start lg:self-auto whitespace-nowrap shrink-0 cursor-pointer"
        >
          <FolderArchive className="w-4 h-4" />
          {zipping ? 'Packaging ZIP...' : 'Download Complete Python Project (.zip)'}
        </button>
      </section>

      {/* Category Filter */}
      <div className="flex flex-wrap items-center gap-1.5">
        {CATEGORIES.map((cat) => (
          <button
            key={cat}
            type="button"
            onClick={() => setCategory(cat)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
              category === cat
                ? 'bg-slate-800 border-slate-700 text-slate-100'
                : 'bg-[#111927] border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {cat}
          </button>
        ))}
      </div>

      {/* File Tree + Code Viewer */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        <aside className="lg:col-span-4 bg-[#111927] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 text-xs font-medium text-slate-300">
            Project Modules ({filteredFiles.length})
          </div>
          <div className="divide-y divide-slate-800/70 max-h-[620px] overflow-y-auto">
            {filteredFiles.map((file) => {
              const isSelected = activeFile?.path === file.path;
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => setSelectedPath(file.path)}
                  className={`w-full text-left px-4 py-3 transition-colors flex items-start justify-between gap-2 cursor-pointer ${
                    isSelected ? 'bg-sky-950/40 text-slate-100' : 'hover:bg-slate-800/40 text-slate-300'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <FileCode2 className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                      <span className="font-mono text-xs truncate">{file.path}</span>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500 pl-5">
                      {file.category}
                    </div>
                  </div>
                  <span className="font-mono text-[11px] text-slate-500 shrink-0 tabular-nums">
                    {(file.sizeBytes / 1024).toFixed(1)} KB
                  </span>
                </button>
              );
            })}
          </div>
        </aside>

        <section className="lg:col-span-8 bg-[#111927] border border-slate-800 rounded-lg overflow-hidden">
          {activeFile ? (
            <>
              <div className="px-5 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-mono text-slate-200 min-w-0">
                  <span className="truncate">{activeFile.path}</span>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="text-slate-400">{activeFile.language}</span>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleCopyFile}
                    className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#0B111A] border border-slate-800 text-slate-300 hover:text-white inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    {copied ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        Copy
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const blob = new Blob([activeFile.content], { type: 'text/plain;charset=utf-8' });
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = activeFile.name;
                      a.click();
                      URL.revokeObjectURL(url);
                    }}
                    className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#0B111A] border border-slate-800 text-slate-300 hover:text-white inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    File
                  </button>
                </div>
              </div>
              <pre className="p-5 overflow-auto text-xs font-mono text-slate-300 leading-relaxed max-h-[620px]">
                {activeFile.content}
              </pre>
            </>
          ) : (
            <div className="p-10 text-center text-sm text-slate-400">
              Select a deliverable file to inspect its source code.
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
