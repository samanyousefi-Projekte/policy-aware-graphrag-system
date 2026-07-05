"""
LLM Module for GraphRAG Security Demo
Updated for new Ollama /api/chat endpoint (v0.3+)
Includes better error handling and fallback messages
"""

import requests
import json

# Use the new chat API endpoint
OLLAMA_URL = "http://localhost:11434/api/chat"
DEFAULT_MODEL = "phi3"  # Recommended: small and fast model (or change to 'llama3.1' / 'mistral')

def query_ollama(query: str, context: str = "", model: str = DEFAULT_MODEL) -> str:
    """
    Query the local Ollama LLM with context and return generated response.
    Compatible with Ollama /api/chat endpoint.
    """
    messages = [
        {"role": "system", "content": "You are a helpful assistant for an access control system."},
        {"role": "user", "content": f"Context:\n{context}\n\nUser question:\n{query}"}
    ]

    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": model,
                "messages": messages,
                "stream": False
            },
            timeout=120
        )

        if response.status_code == 200:
            data = response.json()
            # New API returns {"message": {"role": "...", "content": "..."}}
            content = data.get("message", {}).get("content", "").strip()
            if not content:
                return "⚠️ Model returned an empty response. Try restarting Ollama or switching model."
            return content
        else:
            return f"❌ LLM Error: Status {response.status_code} - {response.text}"

    except requests.exceptions.ConnectionError:
        # When Ollama is not running
        return f"""**Simulated LLM Response** (Ollama not reachable)

Context:
{context[:400]}

Question: {query[:200]}

ℹStart Ollama and pull a model using:
    ollama pull {model}
Then run:
    ollama serve
"""

    except Exception as e:
        return f"⚠️ LLM Error: {str(e)}"


def check_ollama_health() -> bool:
    """Check if Ollama server is available"""
    try:
        response = requests.get("http://localhost:11434/api/tags", timeout=3)
        return response.status_code == 200
    except:
        return False


if __name__ == "__main__":
    print("Testing Ollama Integration (updated version)\n")

    if check_ollama_health():
        print("✓ Ollama is running and reachable\n")
    else:
        print("✗ Ollama is not available.\n")
        print("Start it with: ollama serve\n")
        exit(1)

    context = "User: John Doe, Role: Software Engineer, Department: IT"
    query = "What resources can I access?"

    print(f"Query: {query}")
    print(f"Context: {context}\n")

    response = query_ollama(query, context)
    print("Model Response:\n")
    print(response)
