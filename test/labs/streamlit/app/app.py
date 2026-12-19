# A Streamlit app with a custom component served from frontend/ (as
# components built in-house are).
import streamlit as st
import streamlit.components.v1 as components

lab = components.declare_component("lab", path="frontend")
st.title("Lab")
lab(name="visitor")
