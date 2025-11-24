# stego_utils.py
from PIL import Image
import numpy as np
import io
import struct

class SteganographyUtils:
    @staticmethod
    def embed_data_in_image(image_data, secret_data):
        """
        Embed secret data in image using LSB steganography
        Format: [4 bytes length] + [data]
        """
        try:
            # Open image from bytes
            image = Image.open(io.BytesIO(image_data))
            
            # Convert to RGB if needed
            if image.mode != 'RGB':
                image = image.convert('RGB')
            
            # Convert to numpy array
            img_array = np.array(image)
            height, width, channels = img_array.shape
            
            # Prepare data with length header (4 bytes)
            data_length = len(secret_data)
            header = struct.pack('>I', data_length)  # 4 bytes big-endian
            full_data = header + secret_data
            
            # Convert to binary string
            binary_data = ''.join([format(byte, '08b') for byte in full_data])
            total_bits = len(binary_data)
            
            # Check capacity
            total_pixels = height * width * channels
            if total_bits > total_pixels:
                raise ValueError(f"Image too small. Need {total_bits} bits, but only {total_pixels} available")
            
            # Embed data in LSBs - CORRECT IMPLEMENTATION
            bit_index = 0
            for i in range(height):
                for j in range(width):
                    for k in range(channels):  # R, G, B channels
                        if bit_index < total_bits:
                            # Clear LSB and set to our data bit
                            old_pixel = img_array[i, j, k]
                            new_pixel = (old_pixel & 0xFE) | int(binary_data[bit_index])
                            img_array[i, j, k] = new_pixel
                            bit_index += 1
            
            # Convert back to image and save
            stego_image = Image.fromarray(img_array.astype(np.uint8))
            output_buffer = io.BytesIO()
            stego_image.save(output_buffer, format='PNG', optimize=False)
            
            return output_buffer.getvalue()
            
        except Exception as e:
            raise Exception(f"Steganography embedding failed: {str(e)}")
    
    @staticmethod
    def extract_data_from_image(stego_image_data):
        """
        Extract hidden data from stego image
        """
        try:
            # Open stego image
            image = Image.open(io.BytesIO(stego_image_data))
            
            # Convert to RGB if needed
            if image.mode != 'RGB':
                image = image.convert('RGB')
            
            # Convert to numpy array
            img_array = np.array(image)
            height, width, channels = img_array.shape
            
            # Extract all LSBs
            binary_data = ""
            for i in range(height):
                for j in range(width):
                    for k in range(channels):
                        binary_data += str(img_array[i, j, k] & 1)
            
            # First 32 bits are the data length header
            if len(binary_data) < 32:
                raise ValueError("No hidden data found in image")
            
            # Extract length (first 4 bytes = 32 bits)
            length_bits = binary_data[:32]
            length_bytes = bytes([int(length_bits[i:i+8], 2) for i in range(0, 32, 8)])
            data_length = struct.unpack('>I', length_bytes)[0]
            
            # Calculate total bits needed
            total_bits_needed = 32 + (data_length * 8)
            
            if len(binary_data) < total_bits_needed:
                raise ValueError(f"Incomplete data. Need {total_bits_needed} bits, got {len(binary_data)}")
            
            # Extract the actual data (after the 32-bit header)
            data_bits = binary_data[32:total_bits_needed]
            
            # Convert to bytes
            extracted_bytes = bytes([int(data_bits[i:i+8], 2) for i in range(0, len(data_bits), 8)])
            
            return extracted_bytes
            
        except Exception as e:
            raise Exception(f"Steganography extraction failed: {str(e)}")
    
    @staticmethod
    def calculate_image_capacity(image_data):
        """Calculate maximum data capacity in bytes"""
        try:
            image = Image.open(io.BytesIO(image_data))
            if image.mode != 'RGB':
                image = image.convert('RGB')
            
            width, height = image.size
            # 3 bits per pixel (RGB channels), minus 4 bytes for header
            total_bits = width * height * 3
            capacity_bytes = (total_bits // 8) - 4
            
            return max(0, capacity_bytes)
        except Exception as e:
            print(f"Capacity calculation error: {e}")
            return 0

    @staticmethod
    def test_steganography():
        """Test the steganography implementation"""
        try:
            # Create a test image
            test_image = Image.new('RGB', (100, 100), color='red')
            img_buffer = io.BytesIO()
            test_image.save(img_buffer, format='PNG')
            test_image_data = img_buffer.getvalue()
            
            # Test data
            test_secret = b"Hello, this is a test message for steganography!"
            
            print("Testing steganography...")
            print(f"Original data: {test_secret}")
            print(f"Original data length: {len(test_secret)} bytes")
            
            # Embed data
            stego_image = SteganographyUtils.embed_data_in_image(test_image_data, test_secret)
            print(f"Stego image size: {len(stego_image)} bytes")
            
            # Extract data
            extracted_data = SteganographyUtils.extract_data_from_image(stego_image)
            print(f"Extracted data: {extracted_data}")
            print(f"Extracted data length: {len(extracted_data)} bytes")
            
            # Verify
            if test_secret == extracted_data:
                print("✅ STEGANOGRAPHY TEST PASSED!")
                return True
            else:
                print("❌ STEGANOGRAPHY TEST FAILED!")
                return False
                
        except Exception as e:
            print(f"❌ Steganography test error: {e}")
            return False