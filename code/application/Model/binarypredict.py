import joblib
import numpy as np

FEATURES = [
    'arp.hw.size', 'dns.qry.name', 'dns.qry.qu', 'http.response',
    'icmp.seq_le', 'mqtt.conflag.cleansess', 'mqtt.hdrflags',
    'mqtt.topic_len', 'tcp.ack', 'tcp.ack_raw', 'tcp.checksum',
    'tcp.connection.fin', 'tcp.connection.rst', 'tcp.connection.synack',
    'tcp.len', 'udp.stream', 'udp.time_delta'
]

def get_user_input():
    print("\nProvide values for the following features (numerical input expected):\n")
    user_input = []
    for feature in FEATURES:
        while True:
            try:
                value = float(input(f"{feature}: "))
                user_input.append(value)
                break
            except ValueError:
                print("Invalid input. Please enter a numeric value.")
    return np.array(user_input).reshape(1, -1)

def main():
    model_path = 'models/binary.sav'
    try:
        model = joblib.load(model_path)
    except FileNotFoundError:
        print(f"Model file not found at: {model_path}")
        return

    input_array = get_user_input()
    prediction = model.predict(input_array)[0]

    print("\n Prediction completed.")
    print(f" Predicted Attack Label: {prediction}")

if __name__ == "__main__":
    main()
