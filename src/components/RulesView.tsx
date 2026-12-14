import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { SuricataRule } from '../types/nids';

interface RulesViewProps {
  rules: SuricataRule[];
  suricataYaml: string;
}

const PRIORITY_LABELS: Record<string, { label: string; cls: string }> = {
  '1': { label: 'Priority 1 (High / Critical)', cls: 'text-red-400' },
  '2': { label: 'Priority 2 (Medium / High)', cls: 'text-amber-400' },
  '3': { label: 'Priority 3 (Low)', cls: 'text-sky-400' },
};

export const RulesView: React.FC<RulesViewProps> = ({ rules, suricataYaml }) => {
  const [activeTab, setActiveTab] = useState<'rules' | 'yaml'>('rules');
  const [groupFilter, setGroupFilter] = useState('All');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const groups = ['All', ...Array.from(new Set(rules.map((r) => r.categoryGroup)))];
  const filtered = groupFilter === 'All' ? rules : rules.filter((r) => r.categoryGroup === groupFilter);

  const handleCopy = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1600);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <div className="space-y-5">
      <section className="bg-[#111927] border border-slate-800 rounded-lg p-5 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            Suricata Custom Detection Ruleset &amp; Configuration
          </h2>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl">
            All rules in <span className="font-mono text-slate-300">rules/netshield.rules</span> use passive{' '}
            <span className="font-mono text-slate-300">alert</span> actions only (SID range 9000001–9000012),
            suitable for authorized controlled lab networks.
          </p>
        </div>

        <div className="inline-flex items-center p-1 bg-[#0B111A] border border-slate-800 rounded-md shrink-0">
          <button
            type="button"
            onClick={() => setActiveTab('rules')}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'rules' ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Custom Rules ({rules.length})
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('yaml')}
            className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === 'yaml' ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            suricata.yaml
          </button>
        </div>
      </section>

      {activeTab === 'rules' ? (
        <>
          <div className="flex flex-wrap items-center gap-1.5">
            {groups.map((grp) => (
              <button
                key={grp}
                type="button"
                onClick={() => setGroupFilter(grp)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                  groupFilter === grp
                    ? 'bg-slate-800 border-slate-700 text-slate-100'
                    : 'bg-[#111927] border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {grp}
              </button>
            ))}
          </div>

          <div className="space-y-3">
            {filtered.map((rule) => {
              const prio = PRIORITY_LABELS[rule.priority] ?? {
                label: `Priority ${rule.priority}`,
                cls: 'text-slate-300',
              };
              return (
                <article
                  key={rule.sid}
                  className="bg-[#111927] border border-slate-800 rounded-lg p-5 space-y-3"
                >
                  <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-2">
                    <div>
                      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs font-mono text-slate-400">
                        <span className="text-slate-200 font-medium">SID {rule.sid}</span>
                        <span aria-hidden="true">·</span>
                        <span>{rule.protocol}</span>
                        <span aria-hidden="true">·</span>
                        <span>{rule.categoryGroup}</span>
                        <span aria-hidden="true">·</span>
                        <span className={prio.cls}>{prio.label}</span>
                      </div>
                      <h3 className="mt-1 text-sm font-semibold text-slate-100">{rule.message}</h3>
                    </div>

                    <button
                      type="button"
                      onClick={() => handleCopy(rule.raw, rule.sid)}
                      className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#0B111A] border border-slate-800 text-slate-300 hover:text-white inline-flex items-center gap-1.5 self-start shrink-0 cursor-pointer"
                    >
                      {copiedId === rule.sid ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" />
                          Copy Rule
                        </>
                      )}
                    </button>
                  </div>

                  <div className="bg-[#0B111A] border border-slate-800/80 rounded-md p-3 overflow-x-auto">
                    <code className="text-xs font-mono text-sky-200 whitespace-pre">{rule.raw}</code>
                  </div>

                  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs text-slate-400 pt-1">
                    <div>
                      <span className="text-slate-500">Safe Lab Trigger: </span>
                      <code className="font-mono text-slate-300">{rule.safeTestCommand}</code>
                    </div>
                    <span className="font-mono text-slate-500 shrink-0">
                      classtype:{rule.classtype}
                    </span>
                  </div>
                </article>
              );
            })}
          </div>
        </>
      ) : (
        <section className="bg-[#111927] border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
            <span className="text-xs font-mono text-slate-300">config/suricata.yaml</span>
            <button
              type="button"
              onClick={() => handleCopy(suricataYaml, 'yaml')}
              className="px-2.5 py-1.5 text-xs font-medium rounded-md bg-[#0B111A] border border-slate-800 text-slate-300 hover:text-white inline-flex items-center gap-1.5 cursor-pointer"
            >
              {copiedId === 'yaml' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  Copy YAML
                </>
              )}
            </button>
          </div>
          <pre className="p-5 overflow-x-auto text-xs font-mono text-slate-300 leading-relaxed max-h-[680px]">
            {suricataYaml}
          </pre>
        </section>
      )}
    </div>
  );
};
