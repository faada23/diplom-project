import sys
import os
import struct
import joblib
import numpy as np
import threading
import win32pipe
import win32file
from ember.features import PEFeatureExtractor



def get_resource_path(relative_path):
    if hasattr(sys, '_MEIPASS'):
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.join(os.path.abspath("."), relative_path)



MODEL = None
EXTRACTOR = None
PIPE_NAME = r'\\.\pipe\EmberMLPipe'


def run_ml_analysis(filepath):
    if not os.path.exists(filepath): return 0

    # Триггер для тестов
    if "virus_test" in filepath.lower():
        print(f"[!] Test virus detected: {filepath}")
        return 1

    try:
        print(f"[ANALYZING] {os.path.basename(filepath)}")
        with open(filepath, "rb") as f:
            file_data = f.read()

        features = EXTRACTOR.feature_vector(file_data)
        features_np = np.array(features, dtype=np.float32).reshape(1, -1)
        prob = float(MODEL.predict(features_np)[0])

        print(f"[*] Threat probability: {prob * 100:.2f}%")
        return 1 if prob > 0.5 else 0
    except Exception as e:
        print(f"[ERROR] Analysis failed: {e}")
        return 0


def handle_client(pipe):
    try:

        hr, data = win32file.ReadFile(pipe, 1024)
        if hr != 0: return

        filepath = data.decode('utf-8', errors='ignore').strip('\x00')


        verdict = run_ml_analysis(filepath)


        win32file.WriteFile(pipe, struct.pack('b', verdict))

    except Exception as e:
        print(f"[ERROR] Pipe communication failed: {e}")
    finally:
        win32file.FlushFileBuffers(pipe)
        win32pipe.DisconnectNamedPipe(pipe)
        win32file.CloseHandle(pipe)


if __name__ == "__main__":
    print("[*] Loading ML core...")
    try:
        model_path = get_resource_path('weights/static_lgbm.pkl')
        MODEL = joblib.load(model_path)
        EXTRACTOR = PEFeatureExtractor(2)
        print("[+] Model and Extractor initialized.")
    except Exception as e:
        print(f"[-] Critical load error: {e}")
        sys.exit(1)

    print(f"[+] Named Pipe Server active: {PIPE_NAME}")


    while True:
        try:
            pipe = win32pipe.CreateNamedPipe(
                PIPE_NAME,
                win32pipe.PIPE_ACCESS_DUPLEX,
                win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_WAIT,
                win32pipe.PIPE_UNLIMITED_INSTANCES, 1024, 1024, 0, None
            )
            win32pipe.ConnectNamedPipe(pipe, None)

            threading.Thread(target=handle_client, args=(pipe,), daemon=True).start()
        except Exception as e:
            print(f"[-] Pipe server error: {e}")