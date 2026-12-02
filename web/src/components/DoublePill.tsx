import React from "react";

interface DoublePillProps {
  label: string;
  value: string;
  mono?: boolean;
}

export function DoublePill({ label, value, mono = false }: DoublePillProps) {
  return (
    <div className="inline-flex items-center gap-2.5 rounded-full bg-[#FF8A3D] p-[3px] pl-3.5 shadow-[0_1px_2px_rgba(17,17,19,0.08)]">
      <span className="text-[13px] font-medium tracking-tight text-[#111113]">
        {label}
      </span>
      <span
        className={`rounded-full bg-[#111113] px-3.5 py-1 text-[13px] font-semibold tracking-tight text-[#FAF7F2] ${
          mono ? "font-mono text-[12px]" : ""
        }`}
      >
        {value}
      </span>
    </div>
  );
}
