import type { SVGProps } from "react";

type IconProps = SVGProps<SVGSVGElement>;

function Stroke({ children, ...props }: IconProps) {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      {...props}
    >
      {children}
    </svg>
  );
}

export function ArrowRightIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="M5 12h14M13 6l6 6-6 6" />
    </Stroke>
  );
}

export function ShieldIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="M12 3 5 6v5c0 4.2 2.9 7.5 7 9 4.1-1.5 7-4.8 7-9V6l-7-3Z" />
      <path d="m9 12 2 2 4-4" />
    </Stroke>
  );
}

export function TargetIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <circle cx="12" cy="12" r="8" />
      <circle cx="12" cy="12" r="4" />
      <circle cx="12" cy="12" r="0.6" fill="currentColor" />
    </Stroke>
  );
}

export function BoltIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="M13 2 4 14h7l-1 8 9-12h-7l1-8Z" />
    </Stroke>
  );
}

export function LoopIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="M3 12a9 9 0 0 1 15.5-6.2L21 8M21 3v5h-5" />
      <path d="M21 12a9 9 0 0 1-15.5 6.2L3 16M3 21v-5h5" />
    </Stroke>
  );
}

export function MergeIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <circle cx="6" cy="6" r="2.4" />
      <circle cx="6" cy="18" r="2.4" />
      <circle cx="18" cy="15" r="2.4" />
      <path d="M6 8.4v7.2M8.3 6.4c4.5.4 7 2.3 7.4 6.2" />
    </Stroke>
  );
}

export function PlusIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="M12 5v14M5 12h14" />
    </Stroke>
  );
}

export function MinusIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="M5 12h14" />
    </Stroke>
  );
}

export function GitHubIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" {...props}>
      <path d="M12 2C6.48 2 2 6.58 2 12.25c0 4.53 2.87 8.37 6.84 9.73.5.1.68-.22.68-.49 0-.24-.01-.88-.01-1.73-2.78.62-3.37-1.22-3.37-1.22-.46-1.18-1.11-1.49-1.11-1.49-.91-.64.07-.62.07-.62 1 .07 1.53 1.06 1.53 1.06.89 1.57 2.34 1.12 2.91.85.09-.66.35-1.12.63-1.38-2.22-.26-4.56-1.14-4.56-5.06 0-1.12.39-2.03 1.03-2.75-.1-.26-.45-1.3.1-2.71 0 0 .84-.28 2.75 1.05a9.34 9.34 0 0 1 5 0c1.91-1.33 2.75-1.05 2.75-1.05.55 1.41.2 2.45.1 2.71.64.72 1.03 1.63 1.03 2.75 0 3.93-2.34 4.79-4.57 5.05.36.32.68.94.68 1.9 0 1.37-.01 2.48-.01 2.82 0 .27.18.6.69.49A10.26 10.26 0 0 0 22 12.25C22 6.58 17.52 2 12 2Z" />
    </svg>
  );
}

export function XIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" {...props}>
      <path d="M17.5 3h3l-6.6 7.5L21.7 21h-5.9l-4.6-6-5.3 6H2.9l7-8L2.4 3h6l4.2 5.5L17.5 3Zm-1 16h1.6L8.1 4.7H6.4L16.5 19Z" />
    </svg>
  );
}

export function LinkedInIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" {...props}>
      <path d="M4.98 3.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5ZM3 9h4v12H3V9Zm6 0h3.8v1.7h.05c.53-1 1.83-2.05 3.77-2.05 4.03 0 4.78 2.65 4.78 6.1V21h-4v-5.4c0-1.3-.02-2.95-1.8-2.95-1.8 0-2.07 1.4-2.07 2.85V21H9V9Z" />
    </svg>
  );
}

export function DiscordIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" {...props}>
      <path d="M19.3 5.4A16.7 16.7 0 0 0 15.1 4l-.2.4a12.3 12.3 0 0 1 3.7 1.9 12 12 0 0 0-10.9 0 12.3 12.3 0 0 1 3.7-1.9L11 4a16.7 16.7 0 0 0-4.2 1.4C4 9.5 3.2 13.4 3.6 17.3a16.8 16.8 0 0 0 5.1 2.6l.4-.6a11 11 0 0 1-1.7-.8l.4-.3a12 12 0 0 0 10.3 0l.4.3c-.5.3-1.1.6-1.7.8l.4.6a16.7 16.7 0 0 0 5.1-2.6c.5-4.5-.8-8.4-3.4-11.9ZM9.3 15c-.8 0-1.5-.8-1.5-1.7 0-1 .7-1.7 1.5-1.7s1.5.8 1.5 1.7c0 1-.7 1.7-1.5 1.7Zm5.4 0c-.8 0-1.5-.8-1.5-1.7 0-1 .7-1.7 1.5-1.7s1.5.8 1.5 1.7c0 1-.7 1.7-1.5 1.7Z" />
    </svg>
  );
}

export function StarIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" {...props}>
      <path d="m12 2 2.9 6.3 6.9.7-5.1 4.6 1.4 6.8L12 17.8 5.9 20.4l1.4-6.8L2.2 9l6.9-.7L12 2Z" />
    </svg>
  );
}

export function SparkIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" {...props}>
      <path d="M12 2c.4 4.5 2.5 6.6 7 7-4.5.4-6.6 2.5-7 7-.4-4.5-2.5-6.6-7-7 4.5-.4 6.6-2.5 7-7Z" />
    </svg>
  );
}

// Original SecureScope mascot — "Scout", a friendly lime scope creature.
// Hand-built geometry; not derived from any third-party artwork.
export function ScoutMascot(props: IconProps) {
  return (
    <svg viewBox="0 0 240 240" fill="none" aria-hidden="true" {...props}>
      <defs>
        <radialGradient id="scoutBody" cx="38%" cy="32%" r="80%">
          <stop offset="0%" stopColor="#eaff9c" />
          <stop offset="55%" stopColor="#d7ff5f" />
          <stop offset="100%" stopColor="#a9d63f" />
        </radialGradient>
        <radialGradient id="scoutGlow" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#d7ff5f" stopOpacity="0.5" />
          <stop offset="100%" stopColor="#d7ff5f" stopOpacity="0" />
        </radialGradient>
      </defs>
      <circle cx="120" cy="124" r="104" fill="url(#scoutGlow)" />
      {/* antenna */}
      <path d="M120 40V18" stroke="#7d8f3a" strokeWidth="6" strokeLinecap="round" />
      <circle cx="120" cy="14" r="9" fill="#d7ff5f" />
      {/* body */}
      <path
        d="M120 40c40 0 70 30 70 72 0 44-30 76-70 76s-70-32-70-76c0-42 30-72 70-72Z"
        fill="url(#scoutBody)"
      />
      {/* belly scope ring */}
      <circle cx="120" cy="120" r="44" fill="#0a0b08" opacity="0.9" />
      <circle cx="120" cy="120" r="44" stroke="#0a0b08" strokeWidth="4" />
      <circle cx="120" cy="120" r="30" fill="#0f120b" />
      <circle cx="120" cy="120" r="30" stroke="#b6e84a" strokeWidth="2" opacity="0.5" />
      {/* radar sweep */}
      <path d="M120 120 L150 100 A30 30 0 0 0 120 90 Z" fill="#d7ff5f" opacity="0.55" />
      <circle cx="120" cy="120" r="4" fill="#d7ff5f" />
      {/* eyes */}
      <circle cx="98" cy="86" r="11" fill="#10130b" />
      <circle cx="142" cy="86" r="11" fill="#10130b" />
      <circle cx="101" cy="83" r="3.4" fill="#eaff9c" />
      <circle cx="145" cy="83" r="3.4" fill="#eaff9c" />
      {/* cheek */}
      <path d="M104 102c5 5 27 5 32 0" stroke="#10130b" strokeWidth="4" strokeLinecap="round" />
      {/* feet */}
      <path d="M92 186c0 10-3 16-10 16M148 186c0 10 3 16 10 16" stroke="#a9d63f" strokeWidth="8" strokeLinecap="round" />
    </svg>
  );
}

export function CaretDownIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="m6 9 6 6 6-6" />
    </Stroke>
  );
}

export function WindowIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <rect x="3" y="4" width="18" height="16" rx="1.5" />
      <path d="M3 8h18M7 6h.01" />
    </Stroke>
  );
}

export function TagIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="M20 12 12 20l-8-8V4h8l8 8Z" />
      <circle cx="8" cy="8" r="1.3" fill="currentColor" stroke="none" />
    </Stroke>
  );
}

export function BuildingIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <rect x="4" y="3" width="16" height="18" rx="1" />
      <path d="M9 7h.01M15 7h.01M9 11h.01M15 11h.01M9 15h.01M15 15h.01M10 21v-3h4v3" />
    </Stroke>
  );
}

export function BookIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="M5 4h11a2 2 0 0 1 2 2v14H7a2 2 0 0 1-2-2V4Z" />
      <path d="M5 18a2 2 0 0 1 2-2h11" />
    </Stroke>
  );
}

export function BoxIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="m12 3 8 4.5v9L12 21l-8-4.5v-9L12 3Z" />
      <path d="m4 7.5 8 4.5 8-4.5M12 12v9" />
    </Stroke>
  );
}

// Original SecureScope logo mark — geometric scope cube. Hand-built.
export function LogoMark(props: IconProps) {
  return (
    <svg viewBox="0 0 32 32" fill="none" aria-hidden="true" {...props}>
      <path
        d="M16 2 28 9v14L16 30 4 23V9L16 2Z"
        fill="#26262f"
      />
      <path
        d="M16 2 28 9v14L16 30 4 23V9L16 2Z"
        stroke="#26262f"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <circle cx="16" cy="16" r="6" stroke="#57dd8f" strokeWidth="2.4" />
      <circle cx="16" cy="16" r="1.8" fill="#57dd8f" />
      <path d="M16 7v3M16 22v3M7 16h3M22 16h3" stroke="#57dd8f" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

// Original halftone hero creature — "Scout" rendered as a dithered scope-bot.
// Hand-authored geometry; not derived from any third-party artwork.
export function HeroCreature(props: IconProps) {
  return (
    <svg viewBox="0 0 460 520" fill="none" aria-hidden="true" {...props}>
      <defs>
        <pattern id="htDots" width="8" height="8" patternUnits="userSpaceOnUse">
          <circle cx="4" cy="4" r="2.1" fill="#26262f" />
        </pattern>
        <radialGradient id="htLight" cx="36%" cy="30%" r="62%">
          <stop offset="0%" stopColor="#e7e7e3" stopOpacity="1" />
          <stop offset="60%" stopColor="#e7e7e3" stopOpacity="0.55" />
          <stop offset="100%" stopColor="#e7e7e3" stopOpacity="0" />
        </radialGradient>
        <radialGradient id="htCore" cx="64%" cy="80%" r="60%">
          <stop offset="0%" stopColor="#26262f" stopOpacity="0.55" />
          <stop offset="100%" stopColor="#26262f" stopOpacity="0" />
        </radialGradient>
        <clipPath id="htBody">
          <path d="M230 150c-82 0-138 64-138 156 0 100 56 168 138 168s138-68 138-168c0-92-56-156-138-156Z" />
        </clipPath>
      </defs>

      {/* antenna */}
      <path d="M230 150v-40" stroke="#26262f" strokeWidth="7" strokeLinecap="round" />
      <circle cx="230" cy="98" r="13" fill="#57dd8f" stroke="#26262f" strokeWidth="3" />

      {/* halftone body */}
      <g clipPath="url(#htBody)">
        <rect x="80" y="140" width="300" height="350" fill="url(#htDots)" />
        <rect x="80" y="140" width="300" height="350" fill="url(#htCore)" />
        <rect x="80" y="140" width="300" height="350" fill="url(#htLight)" />
      </g>
      <path
        d="M230 150c-82 0-138 64-138 156 0 100 56 168 138 168s138-68 138-168c0-92-56-156-138-156Z"
        fill="none"
        stroke="#26262f"
        strokeWidth="3"
      />
      {/* green rim light */}
      <path
        d="M330 232c22 36 28 74 22 116"
        fill="none"
        stroke="#34c576"
        strokeWidth="5"
        strokeLinecap="round"
        opacity="0.85"
      />

      {/* eyes */}
      <circle cx="196" cy="248" r="20" fill="#e7e7e3" stroke="#26262f" strokeWidth="3" />
      <circle cx="268" cy="248" r="20" fill="#e7e7e3" stroke="#26262f" strokeWidth="3" />
      <circle cx="202" cy="244" r="7.5" fill="#26262f" />
      <circle cx="274" cy="244" r="7.5" fill="#26262f" />

      {/* scope belly */}
      <circle cx="230" cy="332" r="58" fill="#e7e7e3" stroke="#26262f" strokeWidth="3" />
      <circle cx="230" cy="332" r="40" fill="none" stroke="#57dd8f" strokeWidth="3" />
      <path d="M230 332 L272 304 A50 50 0 0 0 230 282 Z" fill="#57dd8f" opacity="0.6" />
      <circle cx="230" cy="332" r="6" fill="#26262f" />

      {/* feet */}
      <path d="M178 470c-6 16-18 24-34 22M282 470c6 16 18 24 34 22" stroke="#26262f" strokeWidth="9" strokeLinecap="round" />
    </svg>
  );
}

// Animated hero scene: the scope-creature catches a fly with its tongue, on a
// loop. Original geometry + CSS-driven motion (see .lp-tongue / .lp-fly).
export function HeroScene(props: IconProps) {
  return (
    <svg viewBox="0 -30 540 560" fill="none" aria-hidden="true" {...props}>
      <defs>
        <pattern id="hsDots" width="8" height="8" patternUnits="userSpaceOnUse">
          <circle cx="4" cy="4" r="2.1" fill="#26262f" />
        </pattern>
        <radialGradient id="hsLight" cx="36%" cy="30%" r="62%">
          <stop offset="0%" stopColor="#e7e7e3" stopOpacity="1" />
          <stop offset="60%" stopColor="#e7e7e3" stopOpacity="0.55" />
          <stop offset="100%" stopColor="#e7e7e3" stopOpacity="0" />
        </radialGradient>
        <radialGradient id="hsCore" cx="64%" cy="80%" r="60%">
          <stop offset="0%" stopColor="#26262f" stopOpacity="0.55" />
          <stop offset="100%" stopColor="#26262f" stopOpacity="0" />
        </radialGradient>
        <clipPath id="hsBody">
          <path d="M230 150c-82 0-138 64-138 156 0 100 56 168 138 168s138-68 138-168c0-92-56-156-138-156Z" />
        </clipPath>
      </defs>

      <g className="lp-breathe">
        {/* fly (the prey) — drifts in at upper-left */}
        <g className="lp-fly-bob">
          <g className="lp-fly">
            <ellipse cx="110" cy="64" rx="11" ry="8" fill="#cfe9d8" opacity="0.85" transform="rotate(-26 110 64)" />
            <ellipse cx="130" cy="64" rx="11" ry="8" fill="#cfe9d8" opacity="0.85" transform="rotate(26 130 64)" />
            <ellipse cx="120" cy="70" rx="9" ry="11" fill="#26262f" />
            <circle cx="117" cy="64" r="2" fill="#57dd8f" />
            <circle cx="123" cy="64" r="2" fill="#57dd8f" />
            <path d="M116 80l-4 7M124 80l4 7" stroke="#26262f" strokeWidth="2" strokeLinecap="round" />
          </g>
        </g>

        {/* tongue — flicks from the mouth out to the fly */}
        <path
          className="lp-tongue"
          d="M250 286 Q150 205 120 70"
          fill="none"
          stroke="#57dd8f"
          strokeWidth="9"
          strokeLinecap="round"
        />
        <circle className="lp-tongue-tip" cx="120" cy="70" r="9" fill="#57dd8f" />

        {/* antenna */}
        <path d="M230 150v-40" stroke="#26262f" strokeWidth="7" strokeLinecap="round" />
        <circle cx="230" cy="98" r="13" fill="#57dd8f" stroke="#26262f" strokeWidth="3" />

        {/* halftone body */}
        <g clipPath="url(#hsBody)">
          <rect x="80" y="140" width="300" height="350" fill="url(#hsDots)" />
          <rect x="80" y="140" width="300" height="350" fill="url(#hsCore)" />
          <rect x="80" y="140" width="300" height="350" fill="url(#hsLight)" />
        </g>
        <path
          d="M230 150c-82 0-138 64-138 156 0 100 56 168 138 168s138-68 138-168c0-92-56-156-138-156Z"
          fill="none"
          stroke="#26262f"
          strokeWidth="3"
        />
        <path d="M330 232c22 36 28 74 22 116" fill="none" stroke="#34c576" strokeWidth="5" strokeLinecap="round" opacity="0.85" />

        {/* eyes */}
        <circle cx="196" cy="248" r="20" fill="#e7e7e3" stroke="#26262f" strokeWidth="3" />
        <circle cx="268" cy="248" r="20" fill="#e7e7e3" stroke="#26262f" strokeWidth="3" />
        <circle cx="202" cy="244" r="7.5" fill="#26262f" />
        <circle cx="274" cy="244" r="7.5" fill="#26262f" />

        {/* mouth */}
        <ellipse className="lp-mouth" cx="250" cy="286" rx="14" ry="9" fill="#26262f" />

        {/* scope belly */}
        <circle cx="230" cy="338" r="54" fill="#e7e7e3" stroke="#26262f" strokeWidth="3" />
        <circle cx="230" cy="338" r="37" fill="none" stroke="#57dd8f" strokeWidth="3" />
        <path d="M230 338 L270 312 A48 48 0 0 0 230 290 Z" fill="#57dd8f" opacity="0.6" />
        <circle cx="230" cy="338" r="6" fill="#26262f" />

        {/* feet */}
        <path d="M178 474c-6 16-18 24-34 22M282 474c6 16 18 24 34 22" stroke="#26262f" strokeWidth="9" strokeLinecap="round" />
      </g>
    </svg>
  );
}

export function FlyIcon(props: IconProps) {
  return (
    <svg viewBox="0 0 24 24" fill="none" aria-hidden="true" {...props}>
      <ellipse cx="9" cy="9" rx="5" ry="3.4" fill="currentColor" opacity="0.4" transform="rotate(-24 9 9)" />
      <ellipse cx="15" cy="9" rx="5" ry="3.4" fill="currentColor" opacity="0.4" transform="rotate(24 15 9)" />
      <ellipse cx="12" cy="11" rx="4" ry="5" fill="currentColor" />
    </svg>
  );
}

// Technical diagram panels for the dark "agent" section.
export function NodeGraphDiagram(props: IconProps) {
  return (
    <svg viewBox="0 0 220 130" fill="none" aria-hidden="true" {...props}>
      <g stroke="#8f86b8" strokeWidth="1.2" opacity="0.7">
        <path d="M40 30 90 65M90 65 150 35M90 65 150 95M150 35 190 60M150 95 190 60M40 30 50 100M50 100 90 65" />
      </g>
      <g fill="#2c2740" stroke="#b9a9e8" strokeWidth="1.6">
        <circle cx="40" cy="30" r="7" />
        <circle cx="50" cy="100" r="6" />
        <circle cx="150" cy="35" r="6" />
        <circle cx="150" cy="95" r="6" />
        <circle cx="190" cy="60" r="6" />
      </g>
      <circle cx="90" cy="65" r="10" fill="#e7c2f5" stroke="#e7c2f5" />
    </svg>
  );
}

export function WireGridDiagram(props: IconProps) {
  return (
    <svg viewBox="0 0 220 130" fill="none" aria-hidden="true" {...props}>
      <g stroke="#5fd6c0" strokeWidth="1.1" opacity="0.85">
        <path d="M30 110 95 50M125 50 190 110M50 110 105 50M115 50 170 110M75 110 110 50M110 50 145 110" />
        <path d="M40 96 180 96M55 82 165 82M68 70 152 70M80 60 140 60M90 52 130 52" />
      </g>
      <path d="M95 50h30v8H95z" fill="#5fd6c0" opacity="0.35" />
    </svg>
  );
}

export function ScanDiagram(props: IconProps) {
  return (
    <svg viewBox="0 0 220 130" fill="none" aria-hidden="true" {...props}>
      <g stroke="#8f86b8" strokeWidth="1.2" opacity="0.6" fill="none">
        <circle cx="110" cy="65" r="18" />
        <circle cx="110" cy="65" r="36" />
        <circle cx="110" cy="65" r="54" />
      </g>
      <path d="M110 65 L164 38 A60 60 0 0 0 110 5 Z" fill="#e7c2f5" opacity="0.28" />
      <path d="M110 65 L164 38" stroke="#e7c2f5" strokeWidth="1.6" />
      <circle cx="150" cy="44" r="4" fill="#e7c2f5" />
      <circle cx="84" cy="92" r="3" fill="#5fd6c0" />
      <circle cx="110" cy="65" r="3.4" fill="#e7c2f5" />
    </svg>
  );
}

// Pixel-dither transition band between two sections.
export function PixelDivide({
  top,
  bottom,
  className,
}: {
  top: string;
  bottom: string;
  className?: string;
}) {
  const cols = 80;
  const rows = 9;
  const cell = 15;
  const rects: React.ReactNode[] = [];
  for (let c = 0; c < cols; c++) {
    const boundary = 4 + 2.4 * Math.sin(c * 0.46) + 1.2 * Math.sin(c * 1.7 + 1.3);
    for (let r = 0; r < rows; r++) {
      let isTop = r < boundary;
      // deterministic dither band around the boundary
      if (r >= boundary && r < boundary + 1 && c % 2 === 0) isTop = true;
      if (r >= boundary - 1 && r < boundary && c % 3 === 0) isTop = false;
      rects.push(
        <rect
          key={`${c}-${r}`}
          x={c * cell}
          y={r * cell}
          width={cell + 0.6}
          height={cell + 0.6}
          fill={isTop ? top : bottom}
        />,
      );
    }
  }
  return (
    <svg
      className={className}
      viewBox={`0 0 ${cols * cell} ${rows * cell}`}
      preserveAspectRatio="none"
      aria-hidden="true"
    >
      {rects}
    </svg>
  );
}

// Modified footer mark — scope aperture rendered as a soft square badge.
export function FooterMark(props: IconProps) {
  return (
    <svg viewBox="0 0 32 32" fill="none" aria-hidden="true" {...props}>
      <rect x="2" y="2" width="28" height="28" rx="9" fill="#57dd8f" />
      <circle cx="16" cy="16" r="7" fill="none" stroke="#26262f" strokeWidth="2.4" />
      <circle cx="16" cy="16" r="2" fill="#26262f" />
      <path d="M16 6v4M16 22v4M6 16h4M22 16h4" stroke="#26262f" strokeWidth="2.2" strokeLinecap="round" />
    </svg>
  );
}

/* ---- Dashboard (Greptile-app) chrome icons ---- */
export function PeopleIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <circle cx="9" cy="8" r="3" />
      <path d="M3.5 19a5.5 5.5 0 0 1 11 0" />
      <path d="M16 6a3 3 0 0 1 0 6M21 19a5.5 5.5 0 0 0-4-5.3" />
    </Stroke>
  );
}

export function RepoIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="M6 4h12a1 1 0 0 1 1 1v15l-7-3-7 3V5a1 1 0 0 1 1-1Z" />
      <path d="M9 4v9" />
    </Stroke>
  );
}

export function UserIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <circle cx="12" cy="8" r="3.4" />
      <path d="M5 20a7 7 0 0 1 14 0" />
    </Stroke>
  );
}

export function CalendarIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <rect x="4" y="5" width="16" height="16" rx="2" />
      <path d="M4 9h16M8 3v4M16 3v4" />
    </Stroke>
  );
}

export function ExportIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="M12 14V4M8.5 7.5 12 4l3.5 3.5" />
      <path d="M5 13v5a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2v-5" />
    </Stroke>
  );
}

export function BugIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <rect x="8" y="7" width="8" height="11" rx="4" />
      <path d="M9 4l1.5 2M15 4l-1.5 2M8 11H4M20 11h-4M8 15H4M20 15h-4M8 7l-1.5-1M16 7l1.5-1" />
    </Stroke>
  );
}

export function BarsIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="M5 20V10M12 20V4M19 20v-7" />
    </Stroke>
  );
}

export function InfoIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v5M12 7.5v.1" />
    </Stroke>
  );
}

export function GiftIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <rect x="4" y="9" width="16" height="12" rx="1" />
      <path d="M3 9h18M12 9v12M9 9a2.5 2.5 0 1 1 3-2.5A2.5 2.5 0 1 1 15 9" />
    </Stroke>
  );
}

export function SwitchVertIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <path d="m8 9 4-4 4 4M8 15l4 4 4-4" />
    </Stroke>
  );
}

export function MergeTimeIcon(props: IconProps) {
  return (
    <Stroke {...props}>
      <circle cx="6" cy="6" r="2.4" />
      <circle cx="6" cy="18" r="2.4" />
      <path d="M6 8.4v7.2M8.4 6H14a3 3 0 0 1 3 3v3" />
      <path d="M17 9v3.5M14.5 11l2.5 1.5L19.5 11" />
    </Stroke>
  );
}
