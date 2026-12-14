require "faraday"
require "json"

module Certiclient
  class Bundle
    def initialize(hsh)
      @status = hsh["status"]
      if okay?
        %w(common_name names key key_type cert chain).each do |fld|
          instance_variable_set("@#{fld}", hsh[fld])
        end
        @pkcs12 = Certiclient.call(@common_name, @names, @key_type, true) 
      else
        @reason = hsh["reason"]
      end
    end

    attr_reader :status, :common_name, :names, :key,
                :key_type, :cert, :chain, :pkcs12

    def okay?
      @status == "ok"
    end

    def to_s
      if okay?
        "Valid bundle for #{@common_name}."
      else
        "Renew failed! Server gave reason:\n\t" + @reason
      end
    end
  end

  def self.setup(server, secret)
    @server = server
    @secret = secret
  end

  def self.renew(common_name, names = [common_name], key_type = "EC")
    req = Certiclient.call(common_name, names, key_type, false)
    res = JSON.parse(req)
    Bundle.new(res)
  end

  def self.call(common_name, names = [common_name],
                key_type = "EC", pkcs12 = false)
    Faraday.post("https://#{@server}/api/v1/bundle",
                 {common_name: common_name,
                  names: names,
                  key_type: key_type}.to_json,
                 {accept: "application/" +
                          (pkcs12 ? "x-pkcs12" : "json"),
                  "content-type": "application/json",
                  "X-API-KEY": @secret,
                  charset: "utf-8"}).body
  end
end
