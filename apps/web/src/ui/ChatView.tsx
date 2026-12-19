/**
 * 聊天视图（管理员后台内嵌 / 对方聊天页共用）：
 * 消息列表 + 输入框 + 图片发送（§5.8）+ 状态指示 + 剩余时间倒计时 + 信息包气泡（§3、§5.4）。
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { DidaClient, type ConnState } from "../ws/client";
import {
  clearLocalKeyPair,
  generateKeyPair,
  loadAdminSalt,
  loadChatWmConfig,
  loadLocalKeyPair,
  loadPartWmConfig,
  loadWmEnv,
  savePartWmConfig,
  saveWmEnv,
  saveLocalKeyPair,
  type KeyPair,
} from "../crypto/crypto";
import Watermark, { deviceInfo } from "./Watermark";
import {
  disposePreparedImg,
  ImageTooLargeError,
  ImageUnsupportedError,
  prepareImageFile,
  type PreparedImg,
} from "./image";
import { wsUrl } from "../api";
import type { ImgPayload, Role, WatermarkConfig } from "@dida/shared";
import { MSG_MAX_BYTES } from "@dida/shared";

interface Props {
  role: Role;
  /** 管理员 token（role=admin） */
  credential?: string;
  /** 会话 ID（role=admin） */
  sessionId?: string;
  /** 邀请码（role=participant） */
  code?: string;
  /** 会话结束后回调（返回上级页面） */
  onEnded?: (reason: string) => void;
  onUnauthorized?: () => void;
}

const END_TEXT: Record<string, string> = {
  ttl: "会话已到期，已终止并清除",
  "admin-end": "管理员已结束会话并清除",
  "key-loss": "密钥已变化（如开了第二个标签页），会话已终止并清除",
  "grace-timeout": "对方长时间未返回，会话已终止并清除",
};

interface ChatMsg {
  text: string;
  ts: number;
  mine: boolean;
  /** 信息包（§5.4）：截断展示 + 一键复制全文 */
  packet?: boolean;
  /** 图片消息（§5.8）：气泡内渲染缩略图，点击 lightbox 放大 */
  img?: ImgPayload;
}

/** 信息包气泡截断预览：前 24 字符 + 省略号 */
function packetPreview(text: string): string {
  const chars = Array.from(text.trim());
  return chars.length > 24 ? chars.slice(0, 24).join("") + "…" : chars.join("");
}

export default function ChatView({
  role,
  credential,
  sessionId,
  code,
  onEnded,
  onUnauthorized,
}: Props) {
  const [state, setState] = useState<ConnState>("connecting");
  const [stateDetail, setStateDetail] = useState<string | undefined>();
  const [messages, setMessages] = useState<ChatMsg[]>([]);
  const [deadline, setDeadline] = useState<number | null>(null);
  const [now, setNow] = useState(Date.now());
  const [lostTotal, setLostTotal] = useState(0);
  const [peerLeft, setPeerLeft] = useState(false);
  const [input, setInput] = useState("");
  const [tooLong, setTooLong] = useState(false);
  /** 信息包复制反馈：最近一次复制的消息下标 */
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  /** 图片消息（§5.8）：待发送图片（预览条）/ 处理中 / 错误提示 / lightbox 放大 */
  const [pendingImg, setPendingImg] = useState<PreparedImg | null>(null);
  const [imgBusy, setImgBusy] = useState(false);
  const [imgError, setImgError] = useState<string | null>(null);
  const [lightbox, setLightbox] = useState<ImgPayload | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  /**
   * 水印配置（§5.7）：undefined = 信号未到（渲染门控，缓冲消息）；
   * null = 明确未启用；对象 = 启用。管理员端恒 null（不显示水印、不门控）。
   * participant 初始值取 sessionStorage 缓存（刷新重连免等待）。
   */
  const [wm, setWm] = useState<WatermarkConfig | null | undefined>(() =>
    role === "participant" && code ? loadPartWmConfig(code) : null,
  );
  const wmRef = useRef<WatermarkConfig | null | undefined>(wm);
  /** 渲染门控缓冲：水印信号未到时暂存的待显示消息 */
  const pendingRef = useRef<ChatMsg[]>([]);
  const clientRef = useRef<DidaClient | null>(null);
  const keyRef = useRef<KeyPair | null>(null);
  const messagesRef = useRef<HTMLDivElement | null>(null);
  const copiedTimerRef = useRef<number | null>(null);
  /** 渲染门控兜底计时器（§5.7） */
  const wmGateTimerRef = useRef<number | null>(null);

  // 加载/生成本方密钥（sessionStorage；刷新后同密钥 = 续聊）
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const admin = role === "admin";
      let kp = await loadLocalKeyPair(admin ? "admin" : "part");
      let salt: Uint8Array | undefined;
      if (!kp) {
        kp = await generateKeyPair();
        if (admin) salt = crypto.getRandomValues(new Uint8Array(32));
        await saveLocalKeyPair(admin ? "admin" : "part", kp, salt);
      } else if (admin) {
        salt = loadAdminSalt() ?? undefined;
      }
      if (cancelled) return;
      keyRef.current = kp;
      clientRef.current = new DidaClient({
        wsUrl: wsUrl(),
        role,
        credential,
        sessionId,
        code,
        keyPair: kp,
        salt,
        onState: (s, detail) => {
          setState(s);
          setStateDetail(detail);
          if (s === "error" && detail === "bad-cred") onUnauthorized?.();
          // 管理员端：密钥就绪即下发水印控制消息（§5.7）；未配置也发 wm=null
          // 作为显式信号，放行对端渲染门控。每次重连重发（seq 递增，幂等应用）。
          if (role === "admin" && s === "ready") {
            void clientRef.current?.sendWatermark(
              loadChatWmConfig(sessionId ?? ""),
            );
          }
          // participant：ready 后 15s 仍未收到水印信号（如部署瞬间的旧版管理端）
          // → 按"无水印"放行门控，避免界面永久卡死（水印为威慑，放行无损安全性）
          if (role === "participant" && s === "ready") {
            if (wmGateTimerRef.current)
              window.clearTimeout(wmGateTimerRef.current);
            wmGateTimerRef.current = window.setTimeout(() => {
              if (wmRef.current === undefined) {
                wmRef.current = null;
                setWm(null);
                const buf = pendingRef.current;
                pendingRef.current = [];
                if (buf.length) setMessages((prev) => [...prev, ...buf]);
              }
            }, 15_000);
          }
        },
        onOk: (f) => {
          // participant：缓存首次加入时 Worker 注入的 IP/服务端时间（首次为准）
          if (role === "participant" && code) {
            saveWmEnv(code, { ip: f.ip, ts: f.ts });
          }
        },
        onMessage: (m) => {
          // 能收到对端消息即对端在线：兜底清"对方暂时离开"
          setPeerLeft(false);
          // 水印控制消息（§5.7）：不进消息列表；participant 据此解除渲染门控
          if (m.wm !== undefined) {
            if (role === "participant") {
              setWm(m.wm);
              wmRef.current = m.wm;
              if (code) savePartWmConfig(code, m.wm);
              const buf = pendingRef.current;
              pendingRef.current = [];
              if (buf.length) setMessages((prev) => [...prev, ...buf]);
            }
            return;
          }
          const msg: ChatMsg = {
            text: m.text,
            ts: m.ts,
            mine: false,
            packet: m.packet,
            img: m.img,
          };
          // 渲染门控：水印信号未到前缓冲（内容等水印加载好再出现）
          if (role === "participant" && wmRef.current === undefined) {
            if (pendingRef.current.length < 500) pendingRef.current.push(msg);
            return;
          }
          setMessages((prev) => [...prev, msg]);
        },
        onPeerMeta: (meta) => {
          if (meta.deadline !== undefined) setDeadline(meta.deadline);
        },
        onLost: (n) => setLostTotal((t) => t + n),
        onPeerLeft: () => setPeerLeft(true),
        onPeerBack: () => setPeerLeft(false),
        onEnd: (reason) => {
          // ended 全清（§4.2）：本方密钥/token 一并清除
          clearLocalKeyPair(role === "admin" ? "admin" : "part");
          onEnded?.(reason);
        },
        onError: (c) => {
          if (c === "bad-cred") onUnauthorized?.();
        },
      });
    })();
    return () => {
      cancelled = true;
      if (wmGateTimerRef.current) window.clearTimeout(wmGateTimerRef.current);
      clientRef.current?.dispose();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [role, credential, sessionId, code]);

  // 倒计时
  useEffect(() => {
    if (deadline === null) return;
    const t = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(t);
  }, [deadline]);

  // 复制反馈计时器清理
  useEffect(() => {
    return () => {
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
    };
  }, []);

  // 组件卸载：回收待发送图片的 blob URL
  const pendingImgRef = useRef<PreparedImg | null>(null);
  pendingImgRef.current = pendingImg;
  useEffect(
    () => () => {
      disposePreparedImg(pendingImgRef.current);
    },
    [],
  );

  // lightbox：Esc 关闭
  useEffect(() => {
    if (!lightbox) return;
    const h = (e: KeyboardEvent) => {
      if (e.key === "Escape") setLightbox(null);
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [lightbox]);

  // 滚动到底
  useEffect(() => {
    messagesRef.current?.scrollTo({ top: messagesRef.current.scrollHeight });
  }, [messages]);

  const overLimit = (text: string) =>
    new TextEncoder().encode(text).length > MSG_MAX_BYTES - 32;

  const send = async (packet = false) => {
    const text = input.trim();
    if (!text || !clientRef.current) return;
    if (overLimit(text)) {
      setTooLong(true);
      return;
    }
    const ok = await clientRef.current.sendText(text, packet);
    if (ok) {
      const echo: ChatMsg = { text, ts: Date.now(), mine: true, packet };
      // 门控期间本方消息同样暂缓显示（与接收侧一致）
      if (role === "participant" && wmRef.current === undefined) {
        pendingRef.current.push(echo);
      } else {
        setMessages((prev) => [...prev, echo]);
      }
      setInput("");
      setTooLong(false);
    } else {
      setTooLong(true);
    }
  };

  const copyMsg = (i: number, text: string) => {
    void navigator.clipboard.writeText(text).then(() => {
      setCopiedIdx(i);
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = window.setTimeout(() => setCopiedIdx(null), 1500);
    });
  };

  // ---------- 图片消息（§5.8） ----------

  /** 文件/剪贴板图片 → 压缩管线 → 待发送预览条 */
  const acceptImageFile = async (f: File | Blob) => {
    if (!clientRef.current || state === "ended") return;
    setImgBusy(true);
    setImgError(null);
    try {
      const prepared = await prepareImageFile(f);
      disposePreparedImg(pendingImg);
      setPendingImg(prepared);
    } catch (err) {
      setImgError(
        err instanceof ImageTooLargeError
          ? "图片过大，压缩后仍超过 512KB，未加入"
          : err instanceof ImageUnsupportedError
            ? "不支持的图片格式，未加入"
            : "图片处理失败，未加入",
      );
    } finally {
      setImgBusy(false);
    }
  };

  const onPickImage = () => fileInputRef.current?.click();

  const onImageFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = ""; // 允许连续选择同一文件
    if (f) void acceptImageFile(f);
  };

  const cancelPendingImg = () => {
    disposePreparedImg(pendingImg);
    setPendingImg(null);
  };

  /** 发送图片消息：输入框文字作为说明文字随图发出 */
  const sendImage = async () => {
    const p = pendingImg;
    if (!p || !clientRef.current) return;
    const caption = input.trim();
    const ok = await clientRef.current.sendImage(
      { mime: p.mime, data: p.data },
      caption,
    );
    if (ok) {
      const echo: ChatMsg = {
        text: caption,
        ts: Date.now(),
        mine: true,
        img: { mime: p.mime, data: p.data },
      };
      // 门控期间本方消息同样暂缓显示（与接收侧一致）
      if (role === "participant" && wmRef.current === undefined) {
        pendingRef.current.push(echo);
      } else {
        setMessages((prev) => [...prev, echo]);
      }
      setInput("");
      setTooLong(false);
      setImgError(null);
      disposePreparedImg(p);
      setPendingImg(null);
    } else {
      setImgError("图片消息发送失败（连接未就绪或超出上限）");
    }
  };

  const statusText = (() => {
    if (state === "connecting") return "连接中…";
    if (state === "waiting-peer")
      return role === "admin" ? "等待对方加入…" : "等待管理员…";
    if (state === "ready") return "已连接";
    if (state === "ended") return "会话已结束";
    return "连接出错";
  })();

  const remain =
    deadline !== null ? Math.max(0, deadline - now) : null;
  const remainText =
    remain === null
      ? null
      : `${Math.floor(remain / 3600000)} 小时 ${Math.floor(
          (remain % 3600000) / 60000,
        )} 分 ${Math.floor((remain % 60000) / 1000)} 秒`;

  // 水印文案（§5.7）：按勾选拼接；IP/时间取首次加入时服务端注入值（静态）
  const wmText = useMemo(() => {
    if (role !== "participant" || !wm) return "";
    const env = code ? loadWmEnv(code) : null;
    const parts: string[] = [];
    if (wm.custom) parts.push(wm.custom);
    if (wm.ip) parts.push("IP " + (env?.ip ?? "未知"));
    if (wm.device) parts.push(deviceInfo());
    if (wm.time && env?.ts)
      parts.push(new Date(env.ts).toLocaleString("zh-CN", { hour12: false }));
    return parts.join(" · ");
  }, [role, wm, code]);

  const stClass =
    state === "ready"
      ? "ok"
      : state === "waiting-peer" || state === "connecting"
        ? "wait"
        : state === "error"
          ? "err"
          : "";

  // 剩余时间 < 10 分钟转警示色（§5.7 视觉层，不影响协议行为）
  const ttlUrgent = remain !== null && remain < 600_000;

  return (
    <div className="chat-app">
      <header className="chat-topbar">
        <span className={"st " + stClass}>{statusText}</span>
        {state !== "ended" && <span className="sec-badge">端到端加密</span>}
        {remainText && (
          <span className={"chat-ttl" + (ttlUrgent ? " urgent" : "")}>
            剩余 {remainText}
          </span>
        )}
      </header>

      <div className="stream" ref={messagesRef}>
        {lostTotal > 0 && (
          <div className="sys-tip">断线期间丢失约 {lostTotal} 条消息</div>
        )}
        {peerLeft && state === "ready" && (
          <div className="sys-tip">对方暂时离开 · 60 秒内回来则继续</div>
        )}
        {messages.length === 0 && (
          <div className="sys-tip">
            {state === "ready" ? "开始对话。" : "等待连接…"}
          </div>
        )}
        {messages.map((m, i) => {
          if (m.img) {
            return (
              <div key={i} className={`msg image ${m.mine ? "mine" : "theirs"}`}>
                <img
                  className="bubble-img"
                  src={`data:${m.img.mime};base64,${m.img.data}`}
                  alt="图片消息"
                  onClick={() => setLightbox(m.img ?? null)}
                />
                {m.text && <div className="caption">{m.text}</div>}
                <span className="ts">
                  {new Date(m.ts).toLocaleTimeString("zh-CN", {
                    hour: "2-digit",
                    minute: "2-digit",
                  })}
                </span>
              </div>
            );
          }
          return m.packet ? (
            <div key={i} className={`msg packet ${m.mine ? "mine" : "theirs"}`}>
              <div className="pk">📦 信息包</div>
              <div className="pv">{packetPreview(m.text)}</div>
              <button
                className="copy-btn"
                onClick={() => copyMsg(i, m.text)}
              >
                {copiedIdx === i ? "已复制" : "复制全文"}
              </button>
              <span className="ts">
                {new Date(m.ts).toLocaleTimeString("zh-CN", {
                  hour: "2-digit",
                  minute: "2-digit",
                })}
              </span>
            </div>
          ) : (
            <div key={i} className={`msg ${m.mine ? "mine" : "theirs"}`}>
              {m.text}
              <span className="ts">
                {new Date(m.ts).toLocaleTimeString("zh-CN", {
                  hour: "2-digit",
                  minute: "2-digit",
                })}
              </span>
            </div>
          );
        })}
      </div>

      {state === "ended" && (
        <div className="banner" style={{ margin: "0 20px 14px" }}>
          {END_TEXT[stateDetail ?? ""] ?? "会话已终止"}
        </div>
      )}

      {state !== "ended" && (
        <div className="composer">
          {imgBusy && (
            <div className="img-pending">
              <span className="info">正在处理图片…</span>
            </div>
          )}
          {pendingImg && (
            <div className="img-pending">
              <img src={pendingImg.previewUrl} alt="待发送图片" />
              <span className="info">图片已就绪（≤512KB）· 输入框文字将作为说明随图发送</span>
              <button className="sm" onClick={cancelPendingImg}>
                取消
              </button>
            </div>
          )}
          <input
            ref={fileInputRef}
            type="file"
            accept="image/png,image/jpeg,image/webp,image/gif"
            style={{ display: "none" }}
            onChange={onImageFileChange}
          />
          <div className="box">
            <button
              className="pic"
              onClick={onPickImage}
              disabled={imgBusy || state !== "ready"}
              title="发送图片"
            >
              📷
            </button>
            <textarea
              value={input}
              placeholder="输入消息…"
              onChange={(e) => setInput(e.target.value)}
              onPaste={(e) => {
                const item = Array.from(e.clipboardData?.items ?? []).find(
                  (it) => it.type.startsWith("image/"),
                );
                const f = item?.getAsFile();
                if (!f) return;
                e.preventDefault();
                void acceptImageFile(f);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void (pendingImg ? sendImage() : send());
                }
              }}
            />
            {role === "admin" && !pendingImg && (
              <button onClick={() => void send(true)} disabled={!input.trim()}>
                打包发送
              </button>
            )}
            <button
              className="primary"
              onClick={() => void (pendingImg ? sendImage() : send())}
            >
              {pendingImg ? "发图片" : "发送"}
            </button>
          </div>
          <div className="meta">
            <span>消息端到端加密，服务端不留存</span>
            <span>Enter 发送 · Shift+Enter 换行 · 可粘贴/选择图片</span>
          </div>
        </div>
      )}
      {tooLong && <div className="banner" style={{ margin: "10px 20px 0" }}>单条消息超过 8KB 上限，未发送</div>}
      {imgError && <div className="banner" style={{ margin: "10px 20px 0" }}>{imgError}</div>}
      {stateDetail && state === "error" && (
        <div className="banner" style={{ margin: "10px 20px 0" }}>
          连接错误：{stateDetail}
        </div>
      )}
      {lightbox && (
        <div className="lightbox" onClick={() => setLightbox(null)}>
          <img
            src={`data:${lightbox.mime};base64,${lightbox.data}`}
            alt="图片查看"
          />
        </div>
      )}
      {wmText && <Watermark text={wmText} />}
    </div>
  );
}
