from __future__ import annotations

import os

import ollama
import streamlit as st


MODEL = os.getenv("OLLAMA_MODEL", "qwen3:4b")

st.set_page_config(page_title="Local Ollama Chat", page_icon="🧠")
st.title("Local Ollama Chat")
st.caption(f"Model: {MODEL}")

if "messages" not in st.session_state:
    st.session_state.messages = []

for message in st.session_state.messages:
    with st.chat_message(message["role"]):
        st.markdown(message["content"])

if prompt := st.chat_input("Ask the local model"):
    st.session_state.messages.append(
        {"role": "user", "content": prompt}
    )
    with st.chat_message("user"):
        st.markdown(prompt)

    try:
        response = ollama.chat(
            model=MODEL,
            messages=st.session_state.messages,
            think=False,
            options={"num_ctx": 8192},
        )
    except ollama.ResponseError:
        response = ollama.chat(
            model=MODEL,
            messages=st.session_state.messages,
            options={"num_ctx": 8192},
        )
    answer = response.message.content or ""
    st.session_state.messages.append(
        {"role": "assistant", "content": answer}
    )
    with st.chat_message("assistant"):
        st.markdown(answer)
