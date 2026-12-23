const { data, error } = await supabase.rpc(
  'register_radwa_agent',
  {
    p_code_hash: codeHash,
    p_token_hash: deviceTokenHash,
    p_device_name: (deviceName as string).trim(),
    p_manufacturer: (manufacturer as string).trim(),
    p_model: (model as string).trim(),
    p_android_version: (androidVersion as string).trim()
  }
);
