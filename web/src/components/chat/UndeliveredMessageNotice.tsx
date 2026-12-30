import { useContext, useState } from "react";
import { CircleAlertIcon } from "lucide-react";
import { FailedInputEditContext } from "@/components/chat/conversationScope";
import { Button } from "@/components/ui/button";
import { showToast } from "@/components/ui/toast";
import { PENDING_FILE_PREFIX, type MessageContentBlock } from "@/lib/blocks";
import { downloadSessionFile } from "@/lib/filesApi";
import { newSessionLocation } from "@/lib/newSessionHandoff";
import { useNavigate } from "@/lib/routing";
import { changeFailedInput } from "@/lib/sessionsApi";
import { refreshFailedInputs } from "@/store/chatStore";

/**
 * Download a message's uploaded attachments so a new session can send them again.
 *
 * @returns The files that came back, and the names of those that didn't.
 */
async function recoverAttachments(
  sessionId: string | null,
  content: MessageContentBlock[],
): Promise<{ files: File[]; missing: string[] }> {
  const attachments = content.filter(
    (block) => block.type === "input_image" || block.type === "input_file",
  );
  const results = await Promise.allSettled(
    attachments.map((block) =>
      sessionId !== null && block.file_id && !block.file_id.startsWith(PENDING_FILE_PREFIX)
        ? downloadSessionFile(sessionId, block.file_id, block.filename ?? "attachment")
        : Promise.reject(new Error("no uploaded file")),
    ),
  );
  const files: File[] = [];
  const missing: string[] = [];
  results.forEach((result, index) => {
    if (result.status === "fulfilled") files.push(result.value);
    else missing.push(attachments[index]!.filename ?? "an attachment");
  });
  return { files, missing };
}

/**
 * Recovery actions for a startup input that was never delivered.
 *
 * @param sessionId - The session the message was saved in.
 * @param pendingId - The pending id from the failed input snapshot.
 * @param text - The message text, as the bubble's Copy action copies it.
 * @param content - The message blocks; uploaded attachments are downloaded.
 */
export function UndeliveredMessageNotice({
  sessionId,
  pendingId,
  text,
  content,
}: {
  sessionId: string | null;
  pendingId: string;
  text: string;
  content: MessageContentBlock[];
}) {
  const navigate = useNavigate();
  const canEdit = useContext(FailedInputEditContext);
  const [busy, setBusy] = useState(false);

  async function handleAction(action: "resend" | "dismiss") {
    if (!sessionId) return;
    setBusy(true);
    try {
      const changed = await changeFailedInput(sessionId, pendingId, action);
      const failed = await refreshFailedInputs(sessionId);
      // A full queue leaves the message failed. A stale action finds it gone.
      if (
        action === "resend" &&
        !changed &&
        failed?.some((input) => input.pendingId === pendingId)
      ) {
        showToast(
          "Too many messages are already waiting. Wait for the agent to take them, then send again.",
        );
      }
    } catch {
      showToast(`Couldn't ${action} the message. Try again.`);
    } finally {
      setBusy(false);
    }
  }

  async function startNewSession() {
    setBusy(true);
    const { files, missing } = await recoverAttachments(sessionId, content);
    if (missing.length > 0) {
      showToast(`Couldn't copy ${missing.join(", ")}. Attach again before you send.`);
    }
    navigate(newSessionLocation(text, files));
  }

  const actionProps = {
    variant: "link",
    size: "xs",
    className: "h-auto px-1 text-[11px] text-destructive underline underline-offset-2",
    disabled: busy,
  } as const;

  return (
    <div
      className="flex flex-wrap items-center gap-1 pt-1 text-[11px] leading-4 text-destructive"
      data-testid="message-undelivered"
    >
      <CircleAlertIcon size={12} aria-hidden />
      Not delivered
      {canEdit && sessionId && pendingId && (
        <>
          <Button {...actionProps} onClick={() => void handleAction("resend")}>
            Resend
          </Button>
          <Button
            {...actionProps}
            title="Dismissing this message can't be undone."
            onClick={() => void handleAction("dismiss")}
          >
            Dismiss
          </Button>
        </>
      )}
      <Button {...actionProps} onClick={() => void startNewSession()}>
        Copy message to new session
      </Button>
    </div>
  );
}
