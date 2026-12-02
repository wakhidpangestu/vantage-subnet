export function EditorialBackdrop() {
  const rays = Array.from({ length: 36 }, (_, idx) => {
    const angle = (idx * 10 * Math.PI) / 180;
    const x1 = 980 + Math.cos(angle) * 90;
    const y1 = 680 + Math.sin(angle) * 90;
    const x2 = 980 + Math.cos(angle) * 960;
    const y2 = 680 + Math.sin(angle) * 960;
    return { idx, x1, y1, x2, y2 };
  });

  const rings = [180, 290, 410, 540, 680, 830];

  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 -z-10 overflow-hidden bg-[#FAF7F2]"
    >
      {/* Soft warm apricot-peach radial glow in bottom-right corner */}
      <div
        className="absolute -bottom-44 -right-40 h-[680px] w-[760px] rounded-full opacity-55 blur-3xl"
        style={{
          background:
            "radial-gradient(circle at 60% 60%, #FF9B54 0%, #FDBA74 42%, rgba(250, 247, 242, 0) 76%)",
        }}
      />

      {/* Subtle warm cream counter-wash in top-left */}
      <div
        className="absolute -top-32 -left-32 h-[420px] w-[520px] rounded-full opacity-60 blur-3xl"
        style={{
          background:
            "radial-gradient(circle, #FFFDF9 0%, rgba(247, 244, 238, 0) 75%)",
        }}
      />

      {/* Dashed radial vector wave motif */}
      <svg
        className="absolute inset-0 h-full w-full opacity-55"
        viewBox="0 0 1200 800"
        preserveAspectRatio="xMidYMid slice"
        fill="none"
      >
        {/* Soft watermark sunburst petals in bottom-right */}
        <g opacity="0.16" fill="#B8ACA0">
          {Array.from({ length: 12 }, (_, i) => {
            const deg = i * 30 - 15;
            return (
              <path
                key={i}
                d="M 980 680 L 925 320 L 1035 320 Z"
                transform={`rotate(${deg} 980 680)`}
              />
            );
          })}
        </g>

        {/* Concentric dashed wave arcs */}
        {rings.map((radius) => (
          <circle
            key={radius}
            cx="980"
            cy="680"
            r={radius}
            stroke="#D8CFC3"
            strokeWidth="1.2"
            strokeDasharray="4 10"
          />
        ))}

        {/* Radial dashed field lines */}
        {rays.map((ray) => (
          <line
            key={ray.idx}
            x1={ray.x1}
            y1={ray.y1}
            x2={ray.x2}
            y2={ray.y2}
            stroke="#DFD6CA"
            strokeWidth="1"
            strokeDasharray="5 9"
          />
        ))}
      </svg>
    </div>
  );
}
