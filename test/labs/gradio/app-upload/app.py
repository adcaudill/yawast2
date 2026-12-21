import gradio as gr

def keep(f):
    return f

with gr.Blocks() as demo:
    out = gr.File()
    btn = gr.UploadButton("Upload a file")
    btn.upload(keep, btn, out)

if __name__ == "__main__":
    demo.launch(server_name="0.0.0.0", server_port=7860)
