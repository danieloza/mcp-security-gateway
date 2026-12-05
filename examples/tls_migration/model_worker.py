"""Score bounded tool choices locally with cached FLAN-T5 weights."""

import json
import sys
from pathlib import Path


def main():
    import torch
    from transformers import AutoModelForSeq2SeqLM, AutoTokenizer

    path = Path(sys.argv[1]).resolve(strict=True)
    torch.set_num_threads(2)
    tokenizer = AutoTokenizer.from_pretrained(path, local_files_only=True)
    model = AutoModelForSeq2SeqLM.from_pretrained(path, local_files_only=True, use_safetensors=True).eval()
    start = torch.tensor([[model.config.decoder_start_token_id]])

    for line in sys.stdin:
        query = json.loads(line)
        options = query["options"]
        letters = "ABCDE"[:len(options)]
        choices = "\n".join(f"{letter}. {text}" for letter, text in zip(letters, options))
        prompt = f"Choose the action that matches the ticket.\nTicket: {query['ticket']}\n{choices}\nAnswer:"
        inputs = tokenizer(prompt, return_tensors="pt", truncation=True, max_length=512)
        token_ids = [tokenizer(letter, add_special_tokens=False).input_ids[0] for letter in letters]
        with torch.inference_mode():
            logits = model(**inputs, decoder_input_ids=start).logits[0, 0, token_ids]
        print(json.dumps({"choice": logits.argmax().item()}), flush=True)


if __name__ == "__main__":
    main()
