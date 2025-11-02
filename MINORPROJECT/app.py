from flask import Flask, jsonify, request, render_template
from blockchain import Blockchain # We still use our original blockchain log

# Initialize the Flask app and the blockchain
app = Flask(__name__)
blockchain = Blockchain()

# --- THIS IS OUR SIMULATED SMART CONTRACT ---
# These are the security rules for our system
def smart_contract_ids(device_id, port, request_type, packet_count, data_size):
    """
    This function simulates the logic of a smart contract.
    It takes the 5 input parameters and returns a verdict.
    """
    
    # Rule 1: Port scanning is always an intrusion
    if request_type == "Scan":
        return "Intrusion Detected", "Malicious 'Scan' request"

    # Rule 2: A 'Flood' request with many packets is a DDoS attack
    if request_type == "Flood" and int(packet_count) > 1000:
        return "Intrusion Detected", "DDoS Flood attack detected"
        
    # Rule 3: SSH (on port 22) should only come from the Admin PC
    if int(port) == 22 or request_type == "SSH":
        if device_id != "Admin_PC":
            return "Intrusion Detected", f"Unauthorized SSH attempt from '{device_id}'"
        else:
            return "Normal", "Admin SSH access granted"

    # Rule 4: Unknown devices are suspicious
    if device_id == "Unknown":
        return "Intrusion Detected", "Traffic from 'Unknown' device blocked"

    # If no rules are broken, the traffic is normal
    return "Normal", "Traffic validated and logged"
# --- END OF SMART CONTRACT ---


@app.route('/')
def home():
    """Serves the website's homepage (index.html)."""
    return render_template('index.html')


@app.route('/submit_transaction', methods=['POST'])
def submit_transaction():
    """
    This is the main endpoint.
    1. Receives data from the website.
    2. Runs the Smart Contract logic.
    3. Logs the result to the blockchain.
    """
    data = request.get_json()
    
    # Get the 5 inputs from the website
    device_id = data['device_id']
    port = data['port']
    request_type = data['request_type']
    packet_count = data['packet_count']
    data_size = data['data_size']

    # Execute the smart contract
    verdict, reason = smart_contract_ids(device_id, port, request_type, packet_count, data_size)

    # Log the transaction AND the verdict to the blockchain
    blockchain.new_transaction(
        sender=device_id,
        data={
            "port": port,
            "request_type": request_type,
            "packet_count": packet_count,
            "data_size": data_size,
            "verdict": verdict,
            "reason": reason
        }
    )
    
    # Add the new block to the chain
    blockchain.new_block(proof=12345) # Using a dummy proof
    
    # Send the verdict back to the website
    return jsonify({'verdict': verdict, 'reason': reason})


@app.route('/chain', methods=['GET'])
def full_chain():
    """A helper endpoint to see the entire blockchain's contents."""
    response = {
        'chain': blockchain.chain,
        'length': len(blockchain.chain),
    }
    return jsonify(response), 200


if __name__ == '__main__':
    print("Starting the Smart Contract IDS server...")
    print("Server is running at http://127.0.0.1:5000")
    app.run(host='0.0.0.0', port=5000)