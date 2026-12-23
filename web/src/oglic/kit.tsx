/**
 * The Oglic kit: the parts every Oglic tool shares. The same file lives in each tool,
 * so change it in one place and copy it across. No dependencies beyond React.
 */
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type CSSProperties,
  type MouseEvent as ReactMouseEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from "react";
import { NEXT } from "./next";

export const FONTS =
  "https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600;700;800&family=Geist+Mono:wght@400;500;600&family=Instrument+Serif:ital@1&display=swap";

export function motionAllowed() {
  if (typeof window === "undefined" || !window.matchMedia) return false;
  return !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/* ------------------------------------------------------------------ theme */

/** Runs in <head> before anything is painted, so the page never flashes the wrong theme. */
export const themeScript = (key: string) =>
  `try{var t=localStorage.getItem(${JSON.stringify(key)});if(t==="dark"||(t!=="light"&&matchMedia("(prefers-color-scheme: dark)").matches))document.documentElement.classList.add("dark")}catch(e){}`;

/** Light or dark: the visitor's choice if they made one, otherwise whatever the device uses. */
export function useLights(key: string) {
  const [dark, setDark] = useState(false);
  useEffect(() => {
    // optional: test environments have no matchMedia
    const device = window.matchMedia?.("(prefers-color-scheme: dark)");
    const read = () => {
      let saved: string | null = null;
      try {
        saved = localStorage.getItem(key);
      } catch {
        /* storage unavailable */
      }
      const next = saved === "dark" || (saved !== "light" && !!device?.matches);
      document.documentElement.classList.toggle("dark", next);
      setDark(next);
    };
    read();
    device?.addEventListener("change", read);
    return () => device?.removeEventListener("change", read);
  }, [key]);
  const flip = useCallback(() => {
    const next = !document.documentElement.classList.contains("dark");
    document.documentElement.classList.toggle("dark", next);
    setDark(next);
    try {
      localStorage.setItem(key, next ? "dark" : "light");
    } catch {
      /* storage unavailable */
    }
  }, [key]);
  return { dark, flip };
}
export type Lights = ReturnType<typeof useLights>;

/* ---------------------------------------------------------------- dropping */

/** Files dropped anywhere on the page. True while something is being dragged over it. */
export function useDropAnywhere(onFiles: (files: File[]) => void) {
  const [over, setOver] = useState(false);
  const cb = useRef(onFiles);
  useEffect(() => {
    cb.current = onFiles;
  });
  useEffect(() => {
    let depth = 0;
    const has = (e: DragEvent) => Array.from(e.dataTransfer?.types ?? []).includes("Files");
    const enter = (e: DragEvent) => {
      if (!has(e)) return;
      e.preventDefault();
      depth++;
      setOver(true);
    };
    const move = (e: DragEvent) => {
      if (has(e)) e.preventDefault();
    };
    const leave = (e: DragEvent) => {
      if (!has(e)) return;
      depth = Math.max(0, depth - 1);
      if (!depth) setOver(false);
    };
    const drop = (e: DragEvent) => {
      if (!has(e)) return;
      e.preventDefault();
      depth = 0;
      setOver(false);
      const files = Array.from(e.dataTransfer?.files ?? []);
      if (files.length) cb.current(files);
    };
    window.addEventListener("dragenter", enter);
    window.addEventListener("dragover", move);
    window.addEventListener("dragleave", leave);
    window.addEventListener("drop", drop);
    return () => {
      window.removeEventListener("dragenter", enter);
      window.removeEventListener("dragover", move);
      window.removeEventListener("dragleave", leave);
      window.removeEventListener("drop", drop);
    };
  }, []);
  return over;
}

/** How far along a slider is, for its filled part. */
export const fillTo = (value: number, min: number, max: number) =>
  ({ "--at": `${(Math.min(max, Math.max(min, value)) - min) / ((max - min) / 100)}%` }) as CSSProperties;

/* ----------------------------------------------------------------- the bar */

/** A label that rolls over to its italic twin on hover. */
export function Roll({ children }: { children: string }) {
  return (
    <span className="roll">
      <span>{children}</span>
      <em aria-hidden="true">{children}</em>
    </span>
  );
}

const G_PATH =
  "M287.2969 27.3594H177.8438V0H13.6875V-355.7031H287.2969V-273.6094H123.125V-82.0781H177.8438V-191.5313L287.2969-218.8906Z";

export function OglicMark() {
  return (
    <svg className="bar-mark" width="28" height="28" viewBox="0 0 28 28" aria-hidden="true">
      <rect width="28" height="28" rx="4" fill="currentColor" />
      <path
        transform="translate(6.6 22.6) scale(0.0485)"
        fill="var(--bar, #1800ad)"
        d={G_PATH}
      />
    </svg>
  );
}

/** Dresses the bar in the opposite colours of whatever room is underneath it. */
function useChameleon() {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (typeof requestAnimationFrame === "undefined") return; // test environments
    const bar = ref.current;
    if (!bar) return;
    let raf = 0;
    const update = () => {
      raf = 0;
      const x = window.innerWidth / 2;
      let under: Element | null = null;
      for (const room of document.querySelectorAll(".room")) {
        const r = room.getBoundingClientRect();
        if (r.top <= 36 && r.bottom > 36 && r.left <= x && r.right > x) under = room;
      }
      if (under) {
        const cs = getComputedStyle(under);
        bar.style.setProperty("--bar", cs.getPropertyValue("--k").trim());
        bar.style.setProperty("--bar-text", cs.getPropertyValue("--g").trim());
      }
      const room = document.documentElement.scrollHeight - window.innerHeight;
      bar.style.setProperty("--read", String(room > 0 ? Math.min(1, window.scrollY / room) : 0));
    };
    const queue = () => {
      if (!raf && typeof requestAnimationFrame !== "undefined") raf = requestAnimationFrame(update);
    };
    update();
    if (motionAllowed())
      bar.querySelector(".bar-mark")?.animate([{ rotate: "0deg" }, { rotate: "360deg" }], {
        duration: 620,
        easing: "cubic-bezier(0.3, 1.5, 0.5, 1)",
      });
    window.addEventListener("scroll", queue, { passive: true });
    window.addEventListener("resize", queue);
    const size = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(queue);
    size?.observe(document.body);
    const looks = new MutationObserver(queue);
    looks.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["class", "data-theme"],
    });
    // a page inside the tool can bring its own room
    const swaps = new MutationObserver(queue);
    swaps.observe(document.body, { subtree: true, childList: true, attributeFilter: ["class"] });
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("scroll", queue);
      window.removeEventListener("resize", queue);
      size?.disconnect();
      looks.disconnect();
      swaps.disconnect();
    };
  }, []);
  return ref;
}

/** The bar's bottom edge: a ruler of the whole page. Drag it to scroll. */
function PageRuler() {
  const dragging = useRef(false);
  const scrub = (e: ReactPointerEvent<HTMLDivElement>) => {
    const b = e.currentTarget.getBoundingClientRect();
    const at = Math.min(1, Math.max(0, (e.clientX - b.left) / b.width));
    window.scrollTo({
      top: at * (document.documentElement.scrollHeight - window.innerHeight),
      behavior: "instant",
    });
  };
  const ticks = Array.from({ length: 41 }, (_, i) => (
    <i key={i} className={i % 10 === 0 ? "ten" : i % 5 === 0 ? "five" : undefined} />
  ));
  return (
    <div
      className="ruler"
      aria-hidden="true"
      onPointerDown={(e) => {
        dragging.current = true;
        e.currentTarget.setPointerCapture(e.pointerId);
        scrub(e);
      }}
      onPointerMove={(e) => dragging.current && scrub(e)}
      onPointerUp={() => (dragging.current = false)}
      onPointerCancel={() => (dragging.current = false)}
    >
      <div className="ruler-ticks">{ticks}</div>
      <div className="ruler-ticks done">{ticks}</div>
      <b />
    </div>
  );
}

export function LampIcon({ dark }: { dark: boolean }) {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      {dark ? (
        <>
          <circle cx="12" cy="12" r="5" />
          <path d="M11 1h2v4h-2zM11 19h2v4h-2zM1 11h4v2H1zM19 11h4v2h-4zM3.5 4.9l1.4-1.4 2.8 2.8-1.4 1.4zM16.3 17.7l1.4-1.4 2.8 2.8-1.4 1.4zM3.5 19.1l2.8-2.8 1.4 1.4-2.8 2.8zM16.3 6.3l2.8-2.8 1.4 1.4-2.8 2.8z" />
        </>
      ) : (
        <path d="M21 14.2A9.2 9.2 0 1 1 9.8 3a7.4 7.4 0 0 0 11.2 11.2z" />
      )}
    </svg>
  );
}

export function Bar({
  name,
  lights,
  children,
}: {
  name: string;
  lights?: Lights;
  children?: ReactNode;
}) {
  const ref = useChameleon();
  return (
    <header className="bar-at">
      <div ref={ref} className="bar">
        <div className="bar-row">
          <a className="bar-home" href="https://oglic.com" aria-label="Oglic, all tools">
            <OglicMark />
          </a>
          <span className="bar-name">{name}</span>
          {children}
          {lights && (
            <button
              type="button"
              className="bar-ic bar-lamp"
              onClick={lights.flip}
              aria-label={lights.dark ? "Turn the lights on" : "Turn the lights off"}
              title={lights.dark ? "Lights on" : "Lights off"}
            >
              <LampIcon dark={lights.dark} />
            </button>
          )}
        </div>
        <PageRuler />
      </div>
    </header>
  );
}

/* -------------------------------------------------------------- the footer */

/** D Kurd, a handpan scale: the low centre note, then the eight around the ring. */
const NOTES = [146.83, 220, 233.08, 261.63, 293.66, 329.63, 349.23, 392, 440];
let audio: AudioContext | null = null;
function strike(hz: number) {
  try {
    audio ??= new AudioContext();
    void audio.resume();
    const t = audio.currentTime;
    for (const [ratio, level, decay] of [
      [1, 0.24, 2.6],
      [2, 0.1, 1.7],
      [3, 0.045, 0.9],
    ] as const) {
      const osc = audio.createOscillator();
      const gain = audio.createGain();
      osc.frequency.value = hz * ratio;
      gain.gain.setValueAtTime(0.0001, t);
      gain.gain.exponentialRampToValueAtTime(level, t + 0.008);
      gain.gain.exponentialRampToValueAtTime(0.0001, t + decay);
      osc.connect(gain).connect(audio.destination);
      osc.start(t);
      osc.stop(t + decay);
    }
  } catch {
    /* no audio on this device */
  }
}

const arc = (from: number, to: number) => {
  const at = (deg: number) =>
    `${(150 + 106 * Math.cos((deg * Math.PI) / 180)).toFixed(2)} ${(150 + 106 * Math.sin((deg * Math.PI) / 180)).toFixed(2)}`;
  return `M ${at(from)} A 106 106 0 ${to - from > 180 ? 1 : 0} 1 ${at(to)}`;
};

/** Two other tools that go well with this one. The list for each tool is in next.ts. */
function Next() {
  if (!NEXT.length) return null;
  return (
    <nav className="kit-next" aria-label="Goes well with this">
      <p>Goes well with this</p>
      {NEXT.map((n) => (
        <a key={n.href} href={n.href}>
          <b>{n.name}</b>
          <span>{n.line}</span>
        </a>
      ))}
    </nav>
  );
}

/** The Oglic wordmark. Every letter does something, as it does on oglic.com. */
export function Footer({ lights, promise }: { lights?: Lights; promise: string }) {
  const idle = "Five letters. All of them work.";
  const [say, setSay] = useState(idle);
  const [hit, setHit] = useState({ note: -1, n: 0 });
  const tap = useRef(0);
  const scrolled = useRef(0);

  useEffect(() => {
    let last = window.scrollY;
    const onScroll = () => {
      scrolled.current += Math.abs(window.scrollY - last);
      last = window.scrollY;
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);

  const pan = (e: ReactMouseEvent<HTMLButtonElement>) => {
    const b = e.currentTarget.getBoundingClientRect();
    const x = (e.clientX - b.left) / b.width - 0.5;
    const y = (e.clientY - b.top) / b.height - 0.5;
    const note =
      e.detail === 0
        ? tap.current++ % NOTES.length
        : Math.hypot(x, y) < 0.2
          ? 0
          : 1 + (Math.round((Math.atan2(y, x) * 4) / Math.PI + 8) % 8);
    strike(NOTES[note] ?? 220);
    setHit((h) => ({ note, n: h.n + 1 }));
    setSay("The O is a handpan. Play around the ring.");
  };
  const squash = (e: ReactMouseEvent<HTMLButtonElement>) => {
    if (motionAllowed())
      e.currentTarget.querySelector(".kit-g")?.animate(
        [
          { transform: "none" },
          { transform: "scale(1.15, 0.45)" },
          { transform: "scale(0.75, 1.2)" },
          { transform: "none" },
        ],
        { duration: 620, easing: "cubic-bezier(0.3, 1.5, 0.5, 1)" },
      );
    setSay("Client asked for the logo to be bigger. Then smaller. Then the first one.");
  };
  const measure = () => {
    const m = (scrolled.current / 96) * 0.0254;
    setSay(`You've scrolled about ${m.toFixed(1)} metres on this page.`);
  };
  const flick = () => {
    if (!lights) return setSay("The I is a switch. It isn't wired to anything here.");
    setSay(lights.dark ? "Lights on." : "Lights off.");
    lights.flip();
  };

  return (
    <footer className="room room-indigo kit-foot">
      <div className="wrap">
        <p className="lede">{promise}</p>
        <Next />
        <div className="kit-word">
          <button
            type="button"
            aria-label="O: play the handpan"
            onClick={pan}
            style={{ "--w": 300 } as CSSProperties}
          >
            <svg viewBox="0 0 300 300" aria-hidden="true">
              <circle cx="150" cy="150" r="104" fill="none" stroke="var(--k)" strokeWidth="92" />
              {hit.note === 0 && (
                <circle key={hit.n} className="kit-hit" cx="150" cy="150" r="50" />
              )}
              {NOTES.slice(1).map((n, i) => (
                <g key={n} transform={`rotate(${i * 45} 150 150)`}>
                  <ellipse cx="254" cy="150" rx="24" ry="31" fill="var(--t)" />
                  {hit.note === i + 1 && (
                    <ellipse key={hit.n} className="kit-hit" cx="254" cy="150" rx="24" ry="31" />
                  )}
                </g>
              ))}
            </svg>
          </button>
          <button
            type="button"
            aria-label="G: squash the logo"
            onClick={squash}
            style={{ "--w": 214 } as CSSProperties}
          >
            <svg viewBox="0 0 214 300" aria-hidden="true">
              <g className="kit-g">
                <path
                  transform="scale(0.7832) translate(-13.6875 355.7031)"
                  fill="var(--k)"
                  d={G_PATH}
                />
              </g>
            </svg>
          </button>
          <button
            type="button"
            aria-label="L: measure how far you've scrolled"
            onClick={measure}
            style={{ "--w": 200 } as CSSProperties}
          >
            <svg viewBox="0 0 200 300" aria-hidden="true">
              <path d="M0 0H86V214H200V300H0Z" fill="var(--k)" />
              <g stroke="var(--g)" strokeWidth="3">
                {Array.from({ length: 24 }, (_, i) => (
                  <line key={i} x1="0" x2={i % 4 ? 16 : 32} y1={12 + i * 11} y2={12 + i * 11} />
                ))}
                {Array.from({ length: 14 }, (_, i) => (
                  <line
                    key={`h${i}`}
                    x1={45 + i * 11}
                    x2={45 + i * 11}
                    y1="300"
                    y2={i % 4 ? 284 : 268}
                  />
                ))}
              </g>
            </svg>
          </button>
          <button
            type="button"
            aria-label="I: flip the light switch"
            onClick={flick}
            style={{ "--w": 120 } as CSSProperties}
          >
            <svg viewBox="0 0 120 300" aria-hidden="true">
              <rect width="120" height="300" rx="10" fill="var(--k)" />
              <rect
                x="12"
                y="12"
                width="96"
                height="135"
                rx="4"
                fill="var(--t)"
                style={{
                  transform: lights?.dark ? "translateY(141px)" : "none",
                  transition: "transform 180ms cubic-bezier(0.3, 1.4, 0.5, 1)",
                }}
              />
              <g fill="none" stroke="var(--g)" strokeWidth="9">
                <line x1="60" x2="60" y1="58" y2="100" />
                <circle cx="60" cy="221" r="20" />
              </g>
            </svg>
          </button>
          <button
            type="button"
            aria-label="C: go to all tools on oglic.com"
            onClick={() => window.location.assign("https://oglic.com/#tools")}
            style={{ "--w": 270 } as CSSProperties}
          >
            <svg viewBox="0 0 270 300" aria-hidden="true">
              <path d={arc(38, 322)} fill="none" stroke="var(--k)" strokeWidth="88" />
              <path d={arc(38, 64)} fill="none" stroke="var(--t)" strokeWidth="88" />
              <path d={arc(296, 322)} fill="none" stroke="var(--t)" strokeWidth="88" />
            </svg>
          </button>
        </div>
        <p className="kit-say" role="status">
          {say}
        </p>
        <div className="kit-end">
          <span style={{ paddingBlock: 10 }}>Made by Oglic, a small independent studio.</span>
          <nav aria-label="Oglic">
            <a href="https://oglic.com/#tools">All tools</a>
            <a href="https://oglic.com/about">About</a>
            <a href="https://oglic.com/privacy">Privacy</a>
          </nav>
        </div>
      </div>
    </footer>
  );
}

/**
 * The same wordmark for the tools people open on a hard day: no sounds, no lines, just a way home.
 * Anything the tool has to say (a disclaimer, sources) goes in as children.
 */
export function QuietFooter({ promise, children }: { promise: string; children?: ReactNode }) {
  const letter = (w: number, art: ReactNode) => (
    <span style={{ flex: `${w} 1 0`, minWidth: 0 }}>
      <svg viewBox={`0 0 ${w} 300`} aria-hidden="true">
        {art}
      </svg>
    </span>
  );
  return (
    <footer className="room room-indigo kit-foot">
      <div className="wrap">
        <p className="lede">{promise}</p>
        <Next />
        {children && <div className="kit-small">{children}</div>}
        <a className="kit-word" href="https://oglic.com/#tools" aria-label="All tools on oglic.com">
          {letter(300, <circle cx="150" cy="150" r="104" fill="none" stroke="var(--k)" strokeWidth="92" />)}
          {letter(
            214,
            <path transform="scale(0.7832) translate(-13.6875 355.7031)" fill="var(--k)" d={G_PATH} />,
          )}
          {letter(200, <path d="M0 0H86V214H200V300H0Z" fill="var(--k)" />)}
          {letter(120, <rect x="17" width="86" height="300" fill="var(--k)" />)}
          {letter(270, <path d={arc(38, 322)} fill="none" stroke="var(--k)" strokeWidth="88" />)}
        </a>
        <div className="kit-end">
          <span style={{ paddingBlock: 10 }}>Made by Oglic, a small independent studio.</span>
          <nav aria-label="Oglic">
            <a href="https://oglic.com/#tools">All tools</a>
            <a href="https://oglic.com/about">About</a>
            <a href="https://oglic.com/privacy">Privacy</a>
          </nav>
        </div>
      </div>
    </footer>
  );
}

/* -------------------------------------------------------------- the cursor */

type Shape = "dot" | "link" | "text";
function shapeFor(el: Element | null): Shape {
  if (!el) return "dot";
  if (el.closest(".ruler, .grab, input[type='range'], input[type='color']")) return "link";
  if (el.closest("input:not([type='checkbox']):not([type='radio']), textarea")) return "text";
  if (el.closest("a, button:not(:disabled), label, summary, select, [role='button']")) return "link";
  return "dot";
}
/** The first solid colour behind an element, skipping bits smaller than the cursor. */
function behind(el: Element | null) {
  for (let n = el; n; n = n.parentElement) {
    const bg = getComputedStyle(n).backgroundColor;
    if (bg && bg !== "transparent" && !/[,/] ?0\)$/.test(bg)) {
      const r = n.getBoundingClientRect();
      if (r.width >= 24 && r.height >= 24) return bg;
    }
  }
  return "";
}

/**
 * One small dot, a ring over anything you can use, a bar over text. Mouse only.
 * Steps aside for frames, videos and native dialogs, which would cover it.
 */
export function Cursor() {
  const root = useRef<HTMLDivElement>(null);
  const tipRef = useRef<HTMLDivElement>(null);
  const swatch = useRef<HTMLElement>(null);
  useEffect(() => {
    const box = root.current;
    const tip = tipRef.current;
    const probe = swatch.current;
    if (!box || !tip || !probe) return;
    if (
      !window.matchMedia ||
      !window.matchMedia("(hover: hover) and (pointer: fine)").matches ||
      window.matchMedia("(forced-colors: active), (prefers-contrast: more)").matches
    )
      return;
    const html = document.documentElement;
    let x = 0;
    let y = 0;
    let shown = false;
    let worn = "";
    let over: Element | null = null;

    const hide = () => {
      shown = false;
      over = null;
      box.setAttribute("data-on", "false");
      box.setAttribute("data-press", "false");
      html.classList.remove("has-cursor");
    };
    const dress = (el: Element | null) => {
      if (el?.closest("iframe, video, dialog, [data-own-cursor]")) return hide();
      box.setAttribute("data-shape", shapeFor(el));
      const home = el?.closest(".bar, .room");
      if (!home) return;
      const cs = getComputedStyle(home);
      const bar = home.matches(".bar");
      const ground = cs.getPropertyValue(bar ? "--bar" : "--g").trim();
      const ink = cs.getPropertyValue(bar ? "--bar-text" : "--k").trim();
      if (!ground || !ink) return;
      probe.style.color = ink; // the browser turns it into the same format as the background
      const onInk = behind(el) === getComputedStyle(probe).color;
      const next = onInk ? ink + ground : ground + ink;
      if (next === worn) return;
      worn = next;
      box.style.setProperty("--cg", onInk ? ink : ground);
      box.style.setProperty("--ck", onInk ? ground : ink);
    };
    const look = () => shown && dress(document.elementFromPoint(x, y));
    const onMove = (e: PointerEvent) => {
      if (e.pointerType !== "mouse") return;
      const el = e.target instanceof Element ? e.target : null;
      if (el?.closest("iframe, video, dialog, [data-own-cursor]")) {
        if (shown) hide();
        return;
      }
      x = e.clientX;
      y = e.clientY;
      tip.style.transform = `translate(${x}px, ${y}px)`;
      if (!shown) {
        shown = true;
        html.classList.add("has-cursor");
        box.setAttribute("data-on", "true");
      }
      if (el === over) return;
      over = el;
      dress(el);
    };
    let raf = 0;
    const onScroll = () => {
      if (!raf)
        raf = requestAnimationFrame(() => {
          raf = 0;
          look();
        });
    };
    const onDown = (e: PointerEvent) => {
      if (e.pointerType === "mouse") box.setAttribute("data-press", "true");
    };
    const onUp = () => {
      box.setAttribute("data-press", "false");
      look();
    };
    const onSettled = (e: TransitionEvent) => {
      if (e.propertyName === "background-color") look();
    };
    const looks = new MutationObserver(() => look());
    window.addEventListener("pointermove", onMove, { passive: true });
    window.addEventListener("pointerover", onMove, { passive: true });
    window.addEventListener("pointerdown", onDown, { passive: true, capture: true });
    window.addEventListener("pointerup", onUp, { passive: true });
    window.addEventListener("pointercancel", onUp, { passive: true });
    window.addEventListener("dragenter", hide);
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("blur", hide);
    document.addEventListener("transitionend", onSettled);
    html.addEventListener("pointerleave", hide);
    looks.observe(html, { attributes: true, attributeFilter: ["class", "data-theme"] });
    return () => {
      cancelAnimationFrame(raf);
      hide();
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerover", onMove);
      window.removeEventListener("pointerdown", onDown, { capture: true });
      window.removeEventListener("pointerup", onUp);
      window.removeEventListener("pointercancel", onUp);
      window.removeEventListener("dragenter", hide);
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("blur", hide);
      document.removeEventListener("transitionend", onSettled);
      html.removeEventListener("pointerleave", hide);
      looks.disconnect();
    };
  }, []);
  return (
    <div ref={root} className="cur" data-shape="dot" data-on="false" aria-hidden="true">
      <div ref={tipRef} className="cur-tip">
        <div className="cur-dot" />
      </div>
      <i ref={swatch} />
    </div>
  );
}

/** The page for a wrong address, or for when something breaks. */
export function Lost({ big, children }: { big: string; children: ReactNode }) {
  return (
    <div className="oglic">
      <main className="room room-lilac grow" style={{ display: "grid", alignItems: "center" }}>
        <div className="wrap" style={{ paddingBlock: "6rem 4rem" }}>
          <h1 className="huge">{big}</h1>
          <div className="lost-say">{children}</div>
        </div>
      </main>
      <Cursor />
    </div>
  );
}
