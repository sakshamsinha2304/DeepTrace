"""CPU inference for the published EMBER MalConv research checkpoint."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import logging
from pathlib import Path
from typing import Any


MODEL_PATH = Path(__file__).resolve().parent / "models" / "malconv_ember2018.h5"
MODEL_SHA256 = "957fd697149066ee2926b18d7008997479952fe083e2b3f8e3fa4a35e84b6bd3"
MODEL_BYTES = 12_550_712
MODEL_NAME = "EMBER 2018 MalConv"
MAX_BYTES = 1_048_576
PADDING_BYTE = 256
REVIEW_THRESHOLD = 0.5


def _base_result(status: str, note: str, *, score: float | None = None, label: str | None = None, bytes_scored: int = 0, top_regions: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "status": status,
        "model": MODEL_NAME,
        "score": score,
        "label": label,
        "threshold": REVIEW_THRESHOLD,
        "bytes_scored": bytes_scored,
        "max_bytes": MAX_BYTES,
        "top_regions": top_regions or [],
        "note": note,
    }


def _build_model():
    import h5py
    import numpy as np
    import torch
    from torch import nn

    class MalConv(nn.Module):
        def __init__(self):
            super().__init__()
            self.embedding = nn.Embedding(257, 8)
            self.value_conv = nn.Conv1d(8, 128, kernel_size=500, stride=500)
            self.gate_conv = nn.Conv1d(8, 128, kernel_size=500, stride=500)
            self.hidden = nn.Linear(128, 128)
            self.output = nn.Linear(128, 1)

        def forward(self, byte_ids):
            embedded = self.embedding(byte_ids).transpose(1, 2).contiguous()
            gated = torch.relu(self.value_conv(embedded)) * torch.sigmoid(self.gate_conv(embedded))
            pooled, max_indices = torch.max(gated, dim=2)
            score = torch.sigmoid(self.output(torch.relu(self.hidden(pooled))))
            return score, pooled, max_indices

    if not MODEL_PATH.is_file():
        raise FileNotFoundError("The MalConv weight file is missing.")
    if MODEL_PATH.stat().st_size != MODEL_BYTES:
        raise ValueError("The MalConv weight file has an unexpected size.")
    digest_builder = hashlib.sha256()
    with MODEL_PATH.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest_builder.update(chunk)
    digest = digest_builder.hexdigest()
    if digest != MODEL_SHA256:
        raise ValueError("The MalConv weight file does not match the pinned checksum.")

    model = MalConv()
    with h5py.File(MODEL_PATH, "r") as weights, torch.no_grad():
        def copy_weight(parameter, h5_path, transpose=None):
            value = np.asarray(weights[h5_path][()], dtype=np.float32)
            if transpose is not None:
                value = value.transpose(*transpose).copy()
            parameter.copy_(torch.from_numpy(value))

        copy_weight(model.embedding.weight, "model_weights/embedding_1/embedding_1_2/embeddings:0")
        copy_weight(model.value_conv.weight, "model_weights/conv1d_1/conv1d_1_2/kernel:0", (2, 1, 0))
        copy_weight(model.value_conv.bias, "model_weights/conv1d_1/conv1d_1_2/bias:0")
        copy_weight(model.gate_conv.weight, "model_weights/conv1d_2/conv1d_2_2/kernel:0", (2, 1, 0))
        copy_weight(model.gate_conv.bias, "model_weights/conv1d_2/conv1d_2_2/bias:0")
        copy_weight(model.hidden.weight, "model_weights/dense_1/dense_1_2/kernel:0", (1, 0))
        copy_weight(model.hidden.bias, "model_weights/dense_1/dense_1_2/bias:0")
        copy_weight(model.output.weight, "model_weights/dense_2/dense_2_2/kernel:0", (1, 0))
        copy_weight(model.output.bias, "model_weights/dense_2/dense_2_2/bias:0")
    model.eval()
    return model


@lru_cache(maxsize=1)
def _load_model():
    return _build_model()


def score_pe_bytes(data: bytes, is_pe: bool) -> dict[str, Any]:
    """Return a bounded score for PE input or a clear non-scored state."""
    if not is_pe:
        return _base_result(
            "NOT_APPLICABLE",
            "This model was trained for Windows PE files. The file did not have a valid PE signature.",
        )

    try:
        import numpy as np
        import torch

        model = _load_model()
        byte_count = min(len(data), MAX_BYTES)
        byte_ids = np.full((1, MAX_BYTES), PADDING_BYTE, dtype=np.int64)
        byte_ids[0, :byte_count] = np.frombuffer(data[:byte_count], dtype=np.uint8)
        with torch.inference_mode():
            score_tensor, peak_values, peak_indices = model(torch.from_numpy(byte_ids))
            score = float(score_tensor.item())
        if not np.isfinite(score):
            raise ValueError("The model returned a non-finite score.")

        # Max-pooling keeps one strongest input window per convolution filter.
        # Aggregate those selected windows for a small, model-internal view;
        # this is not a causal attribution for the final score.
        selected_indices = peak_indices[0].cpu().numpy()
        selected_values = peak_values[0].cpu().numpy()
        active_indices = selected_indices[selected_values > 0]
        window_counts = np.bincount(active_indices, minlength=(MAX_BYTES + 499) // 500)
        top_regions = []
        for window_index in np.argsort(window_counts)[::-1]:
            filter_count = int(window_counts[window_index])
            start = int(window_index) * 500
            if filter_count == 0 or start >= byte_count:
                break
            top_regions.append({
                "start_offset": f"0x{start:08X}",
                "end_offset": f"0x{min(start + 500, byte_count):08X}",
                "filter_count": filter_count,
            })
            if len(top_regions) == 3:
                break
        return _base_result(
            "SCORED",
            "MalConv score from EMBER 2018 weights. The model reads the first 1 MiB; listed windows are peak filter-activation locations.",
            score=round(score, 6),
            label="MODEL_FLAG" if score >= REVIEW_THRESHOLD else "NO_MODEL_FLAG",
            bytes_scored=byte_count,
            top_regions=top_regions,
        )
    except Exception:
        logging.getLogger(__name__).exception("MalConv inference failed")
        return _base_result(
            "UNAVAILABLE",
            "MalConv could not run. Check the Python dependencies and the pinned model file; the other file checks still ran.",
        )
