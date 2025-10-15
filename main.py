from app import app  # Use the full version with UI

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
