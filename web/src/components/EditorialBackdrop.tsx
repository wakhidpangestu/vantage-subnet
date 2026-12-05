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
      style={{
        backgroundImage: [
          "radial-gradient(640px circle at 92% 88%, rgba(253, 186, 116, 0.34) 0%, rgba(255, 155, 84, 0.14) 38%, rgba(250, 247, 242, 0) 74%)",
          "radial-gradient(520px circle at 8% 10%, rgba(255, 253, 249, 0.85) 0%, rgba(247, 244, 238, 0) 72%)",
        ].join(", "),
      }}
    >
      {/* Editorial hairline SVG orbital geometry with zero blur filters */}
      <svg
        className="absolute inset-0 h-full w-full opacity-55"
        viewBox="0 0 1200 800"
        preserveAspectRatio="xMidYMid slice"
        fill="none"
      >
        {/* Subtle editorial compass petals in bottom-right */}
        <g opacity="0.14" fill="#B8ACA0">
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

        {/* Concentric dashed orbital arcs */}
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
